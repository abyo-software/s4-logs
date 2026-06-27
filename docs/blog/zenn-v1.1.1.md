---
title: "S4 Logs v1.1.0 / v1.1.1 ─── 4 crate を切り出し、ACME と EMF DoS 防御を載せた話"
emoji: "🪵"
type: "tech"
topics: ["rust", "aws", "cloudwatch", "oss", "rustls"]
published: false
---

abyo software 合同会社で開発・公開している OSS [**S4 Logs**](https://github.com/abyo-software/s4-logs) の v1.1 系について、 設計判断にフォーカスした記事です。 プロダクトそのものの導入は Qiita 側に書いています (公開後に URL 追記)。

v1.1 系で出した 2 つのリリース:

- **v1.1.0** (2026-06-15): `s4logs-core` / `s4logs-gateway` から **4 つの crate** (`s4-objstore` / `s4-observability` / `s4-tls` / `s4-emf`) を切り出した + Gateway に PEM TLS 終端
- **v1.1.1** (2026-06-27): `s4-tls` が既に持っていた **ACME (Let's Encrypt) 経路を CLI まで公開** + `s4-emf` に **expansion DoS を pre-materialization で弾く `samples_bounded()`**

**on-disk フォーマットは一切変えていません** (v1.x の format-freeze 契約は維持)。

「なぜそうしたか」を書きます。 後追いで似たことをする人向けの実話メモです。

## 前提: なぜ 1.1 で抽出 ─── 2 製品同時開発の重複が見えたから

S4 Logs は S4 ファミリの 2 番目で、 同じ家族に [S4](https://github.com/abyo-software/s4) (S3 のコスト削減) があります。 そして次が **S4 Metrics** (CloudWatch Metrics の同じ問題を解く製品)。 v1.0 までは S4 Logs 1 製品しか念頭になかったので、

- S3 ObjectStore 抽象 (`s4logs-core::store::ObjectStore`)
- `/health` + `/ready` + `/metrics` ルータ + Prometheus 登録 + graceful shutdown
- TLS 終端
- EMF パーサ

を全部 `s4logs-core` / `s4logs-gateway` の中に直書きしていました。

S4 Metrics を書き始めて 1 週間でわかったのは、 **これら 4 つはまるごと再利用できる**ということ。 同じものを 2 製品にコピペして並走させる、 もしくは将来の製品分まで含めて 3 重持ちすることになる手前で止めました。

抽出すべきと判断した基準は単純で:

- **ペイロード非依存か** ─── S3 に書くものがログでもメトリクスでも良いなら抽出
- **その crate を消したとき S4 Logs が動かなくなる量が「ガワ」しかないか** ─── ガワ (CLI、 ルーティング設定、 ドメイン特有のロジック) しか残らないなら、 切り出しても接合面のコストに見合う
- **境界の API がドメイン用語を含まないか** ─── 含むとそれは抽象が漏れている

この 3 基準で「Yes」 を取れたのが上の 4 つでした。 取れなかったものもあって、 たとえば WAL や ChunkWriter は「ログイベント」の概念が API に混じっているので無理に切り出さず S4 Logs 側に残しています。

## 抽出した 4 crate それぞれの設計

### `s4-objstore` ─── S3 を「型を持たないバイト列のストア」として見る

`s4logs-core::store::ObjectStore` を取り出して名前を付けただけのように見えますが、 実際には API の境界面を 2 ヶ所だけ変えています。

1. **storage-class の扱いをデータとサイドカーで分岐させる責務はここに持たない** ─── S4 Logs の場合、 データオブジェクトだけ Glacier IR に置き、 サイドカーとマニフェストは Standard に置きたい (GIR の 128 KiB 最小課金とリトリーバル料金の罠を回避するため)。 これは「ペイロードを知っている上位」の判断であって、 ObjectStore は知らない。 だから `put_object(..., storage_class: Option<StorageClass>)` の形で外から渡す。
2. **CRC32C を計算するのは PUT 時、 ETag 検証は GET 時** ─── これは S4 Metrics でも同じ要件なので、 ObjectStore の中に閉じ込めて呼び出し側に裸の CRC ハンドリングを書かせない。

`s4logs-core::store::ObjectStore` は **薄いラッパとして残してあります**。 API 互換性のための再エクスポート + 既存の呼び出し側を一度に書き換えないため。 ライブラリ抽出時の「下を切り替えても上の view は変えない」 パターンとしてはわりと普通の選択肢です。

### `s4-observability` ─── 「観測性のレシピ」 を共有する

`/health` (常時 200)、 `/ready` (DI された `ReadinessProbe` の結果)、 `/metrics` (Prometheus テキスト形式) + プロセスグローバルな Prometheus recorder のインストール + SIGTERM / Ctrl-C の shutdown future。 何回書いても同じ作業なので、 ここでまとめておく価値があります。

設計判断として 1 つだけ書いておきたいのは `ReadinessProbe` を **trait ではなく `Future` を返す FnOnce 系** にしたこと。 S4 Logs の readiness は「実 S3 に対して `ListObjectsV2` が 200 で返るか」 で、 S4 Metrics の readiness は「Prometheus remote-write エンドポイントに HEAD が通るか」 で、 共通の trait に閉じ込めるほどの形が無い。 単に「いま ready か?」 を非同期で返す任意のクロージャでいい。 trait にしたら呼び出し側に空の struct を作らせる儀式が増えるだけで、 何の制約も加えられない。 「**trait は将来増える実装間の制約があるときに切る**」 という指針です。

### `s4-tls` ─── rustls 0.23 で TLS 終端、 PEM と ACME 両対応

v1.0 までは HTTP のみで、 README に「TLS とネットワーク境界の裏で動かしてね」 と書いてありました。 v1.1.0 で Gateway 自身が TLS 終端できるようになりましたが、 これは大きな判断で、 2 つの理由があります:

1. **エッジに ALB を立てるコストが製品にスケールしない**: S4 Logs のターゲットは「CloudWatch Logs の請求書を減らしたい」人で、 そのために ALB ($16.43/月) を増やすのは本末転倒。 単一バイナリでそのままサービスインしたいケースが大半 (ベアメタル、 Fargate サイドカー、 オンプレ)
2. **S4 Metrics 側でも同じ要件が来ることがほぼ確定していた**: 抽出して 1 ヶ所に集めるのが筋

依存性周りで踏んだ罠を 1 つ。 初版を切ったとき `rustls-pemfile = "1"` を使っていたんですが、 これは **unmaintained** で `cargo deny` が advisory を上げます。 v1.0 で `deny.toml` を gate にしていたので CI が落ちました。 修正は rustls 0.23 同梱の [`rustls_pki_types::pem::PemReader`](https://docs.rs/rustls-pki-types/) に乗り換えるだけ:

```rust
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

let cert_chain: Vec<CertificateDer<'static>> =
    CertificateDer::pem_slice_iter(&pem).collect::<Result<_, _>>()?;
let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&pem)?;
```

`rustls-pemfile` が独立 crate として存続する必要が無くなった (rustls 本体に PEM パーサが入った) のがそもそもの理由なので、 lol、 という気持ちで乗り換えました。 これも cargo-deny を CI gate にしておくと自動で警告が来るので、 入れていない方は v1.0 の `deny.toml` を参考にしてください。

ACME (Let's Encrypt) も `s4-tls` の中に **v1.1.0 時点で実装済み**でした。 ただし CLI フラグとしては v1.1.0 では公開せず、 v1.1.1 で公開 ─── これは次節で深掘りします。

### `s4-emf` ─── 「untrusted input を食わせる前提」 のパーサ

CloudWatch Embedded Metric Format (EMF) のパーサ + シリアライザ。 単体では S4 Logs はあまり使いません (Gateway が EMF を理解する余地はあるが今は素通し)。 これを今、 0 から書いたのは **S4 Metrics で必要だから**で、 ファミリ間共有の crate として 1.1.0 に同梱しました。

EMF の expansion DoS 防御 (`samples_bounded`) は v1.1.0 の段階では入っておらず、 v1.1.1 で追加しました ─── これも次節で深掘りします。

## v1.1.1 の 2 機能、 なぜ別 patch リリースに分けたか

v1.1.0 リリース後に「中途半端なまま出した部分」 が 2 つあると気付いたので、 v1.1.1 patch で締めました。 SemVer の厳密解釈では「public API の追加 (新メソッド、 新 CLI フラグ) は minor bump」 なので、 strict には v1.2.0 が正です。 ただし v1.1.0 リリースに本来含めるはずだった追補 (ACME CLI は `s4-tls` 側にライブラリ実装済み、 EMF DoS は v1.1.0 リリース直後の認識漏れ) という性格上、 「v1.1.0 の患部に対する patch」 として 1.1.1 で出すことにしました。 既存 API は無傷で、 v1.1.0 で書いたデータも全部読めます ─── 「strict semver は minor、 ただし patch narrative を保つために 1.1.1」 という運用判断です。

### (1) ACME CLI 公開: `s4-tls` のライブラリには入っていたが、 CLI で呼べなかった

v1.1.0 の `s4-tls` は中で `TlsConfig::Acme { domains, contacts, cache_dir, staging }` という enum variant を持っていて、 `serve_tls(TlsConfig::Acme {...})` を呼べば ACME 経路で起動できる状態でした。 にもかかわらず `s4logs serve` の CLI フラグは `--tls-cert` / `--tls-key` だけで、 ACME variant を組み立てる手段が無かった。 これは「ライブラリには載せたが、 production テストが進んでいない CLI 公開を v1.1.0 では避けた」 という意図的な保留だったのですが、 結果として v1.1.0 のユーザは ACME を使えませんでした。

v1.1.1 で 4 フラグを追加して埋めました:

```bash
s4logs serve --listen 0.0.0.0:443 \
  --bucket my-archive-bucket --prefix s4logs --account 123456789012 \
  --acme-domain logs.example.com \
  --acme-contact ops@example.com \
  --acme-cache-dir /var/lib/s4logs/acme
```

設計判断:

- **`--acme-cache-dir` は必須**: 省略すると再起動毎に account key と issued cert state を失い、 new-account と new-order を毎回切ることになる。 Let's Encrypt production の公式 [rate limits](https://letsencrypt.org/docs/rate-limits/) は「new registrations per IP が 10/3h、 new orders per account が 300/3h、 duplicate certificates per week が 5」 で、 再起動の頻度次第ですぐ近づく。 「必須にしない」 という選択肢自体が罠
- **`--acme-contact` も必須**: ACME プロトコル (RFC 8555) 自体は contact を optional として扱う。 ただし証明書の更新失敗・有効期限・アカウント関連の通知が ACME サーバから飛んでくる先がないと運用がブラインドになる。 S4 Logs 側の方針として「contact 必須」 を CLI 層で固定して fail-fast で reject する
- **`--tls-cert/--tls-key` と `--acme-domain` は mutually exclusive**: 両方指定されたら usage error。 「両方指定したらフォールバック」 みたいな曖昧仕様は将来の事故の元
- **`--acme-staging` は default false**: staging はテスト用 (発行される証明書がブラウザに untrusted)。 production が default で何の宣言もなく Let's Encrypt 本番に発行リクエストが行く

TLS-ALPN-01 challenge は同一ポートで証明書取得と通常トラフィックを同居させる方式なので、 :443 を bind するだけ。 challenge 用に :80 を別途開けたり HTTP-01 用の WebRoot を用意する必要がありません。 (HTTP-01 を選ばなかった理由がこれ、 ACME 経路は port 1 つで完結したい)

実装は [`crates/s4logs-cli/src/commands/serve.rs`](https://github.com/abyo-software/s4-logs/blob/main/crates/s4logs-cli/src/commands/serve.rs) の `resolve_tls()` にまとまっています。 PEM/ACME の成功系・必須引数・排他・空文字 / 空白 / URL や port 付き domain・wildcard domain・LDH 違反 domain (interior whitespace、 double dot、 trailing hyphen)・unsupported scheme contact・mailto stricter validation (double slash、 whitespace) の reject・trim 正規化・`mailto:` URI 受理までを組み合わせテストでカバー (`commands::serve::tests::*`、 現在 25 ケース)。

### (2) `s4-emf::samples_bounded()`: untrusted input の expansion DoS を pre-materialization で弾く

`EmfDocument::samples()` は flattening の段で爆発します。 こんな入力を考えます:

```json
{
  "_aws": {
    "Timestamp": 1574109732004,
    "CloudWatchMetrics": [{
      "Namespace": "MyApp",
      "Dimensions": [["d"], ["d"], ["d"], /* ... 10000 個並べる ... */],
      "Metrics": [{ "Name": "latency" }]
    }]
  },
  "d": "x",
  "latency": [1.0, 2.0, 3.0, /* ... 10000 個並べる ... */]
}
```

百 KB 台の JSON 入力です。 `samples()` はこれを (directive × metric × dimension_set) ごとに 1 `EmfSample` を作って、 その値配列を毎回 clone します。 結果は **1 億要素 × f64 = 約 800 MB (約 763 MiB)** のメモリ確保 (1 万 × 1 万 × 8 byte = 8 × 10^8 byte)。 さらに重ねれば数百 KB の入力から数百 GB を引き出せます。 これは古典的な EMF expansion DoS のパターンです。

修正方針は単純で、 **materialize する前にサイズを計算する**:

```rust
pub fn samples_bounded(
    &self,
    max_samples: usize,
    max_values: usize,
) -> Result<Vec<EmfSample>, EmfError> {
    let (samples, values) = self.expansion_estimate(); // saturating arithmetic
    if samples > max_samples || values > max_values {
        return Err(EmfError::ExpansionTooLarge {
            samples,
            values,
            max_samples,
            max_values,
        });
    }
    Ok(self.samples())
}
```

ポイント:

- `expansion_estimate()` は配列を **clone せず長さだけ見る**ので O(directive 数 × metric 数)、 入力サイズで線形以下
- saturating arithmetic を使うことで adversarial overflow で cap を回り込まれない (`usize::MAX` で頭打ち)
- 正常な document に対しては `samples_bounded(N, N)` の結果は `samples()` と **同一** (テストで担保: `samples_bounded_matches_samples_for_normal_doc`)
- histogram form (`{ "Values": [...], "Counts": [...] }`) は `samples()` が両方 clone するので、 estimate も `Values.len() + Counts.len()` で数える。 同じ histogram で `Values` と `Counts` 両方が長い場合の f64 element clone を見落とさないため
- `samples()` は trusted な caller (= 自分が書いた EMF を round-trip する箇所) でだけ使う、 と docstring で誘導

### parse 時の allocation 削減 (おまけ修正)

`samples_bounded` を入れた後で気付いたんですが、 元の `parse()` は validation 目的で `metric_values()` を呼んでいて、 これが metric の `Vec<f64>` (と histogram の `Counts` Vec) を作って即捨てる、 という処理になっていました。 つまり大きな `Values` 配列を持つ document は、 `samples_bounded` の cap に到達する前の parse 段階で巨大な alloc が走る穴。 さらに同じ metric を複数 directive から参照する document は、 同じ配列を validation のたびに毎回 materialize する amplification まで持っていました。

修正は単純で、 **non-allocating validator** (`validate_metric_value`) を分けて、 parse 側はそちらに切り替え:

```rust
fn validate_metric_value(name: &str, value: &Value) -> Result<(), EmfError> {
    match value {
        Value::Number(n) => /* as_f64().is_some() か検査するだけ */,
        Value::Array(items) => /* items.iter().all(as_f64) 検査だけ、 Vec<f64> は作らない */,
        Value::Object(obj) => /* Values + Counts の型・長さ一致を見るだけ、 Vec<f64> は作らない */,
        _ => Err(...),
    }
}
```

`metric_values()` (実 `Vec<f64>` 化) は `samples()` が actually sample を materialize する時にだけ呼ばれる、 という分離。 これで「`parse()` を通っただけで 100 MB allocate」 という攻撃ベクトルが閉じます。

dimension 側も同様に `validate_dimension_value` を分離。 旧 `dimension_value()` は `Value::String(s) => Ok(s.clone())` で string clone を返していたので、 parse 側でその clone が即捨てられる無駄が発生していました。 新 validator は `value.as_str().is_some()` だけ見るので alloc しません。

さらに parse() 内で `HashSet<&str>` を使った memoize を入れて、 **同じ top-level member は 1 度だけ validate** するようにしました。 同じ metric を複数 directive から参照する document で、 巨大配列を毎回再走査して CPU を吸う amplification も封じ。

回帰テスト 4 つ追加 (parse の non-allocating 確認 2 件 + memoize 確認 2 件: `parse_memoizes_repeated_metric_references_across_directives`、 `parse_memoizes_repeated_dimension_references_across_sets`)。 機能的には parse 成功・エラーパスを確認しているだけですが、 「allocation 走らせない」「再走査しない」 の担保は実装選択 (validator を使うこと + HashSet で memoize すること) に持たせています。

**bound しないもの (honest framing)**: `samples_bounded` は f64 element 数を bound しますが、 **string clone は bound しません**。 ここに含まれるのは dimension key/value だけでなく、 directive の `namespace`、 metric の `name`、 optional `unit` も含みます ─── `samples()` は sample 1 個ごとにこれら全部を clone します。 `parse()` もこれらの文字列長を enforce しないので、 1 つの dimension value や namespace に 100 MiB の string を入れた document は通ります。 untrusted な EMF を受ける呼び出し側は、 `samples_bounded` の前段で**入力 JSON 全体のサイズを cap してください** (HTTP request body limit、 例えば 1 MiB)。 これは「`samples_bounded` が第 2 防御線、 入力サイズ cap が第 1」 という設計です。 byte-level metadata cap が必要な場面のために、 将来 minor リリースで `samples_bounded_bytes` の追加を検討します。 今の patch では multiplicative blow-up の本丸 (f64 expansion) を抑えることに focus しました。

テストの境界条件 `samples_bounded_boundary_exact_cap_accepted_one_over_rejected` で「ちょうど cap」 と「cap + 1」 の挙動が安定していることを担保しています。 要素数推定の関数 `metric_numeric_element_len` は scalar (= 1)、 array (= len、 要素型は見ない)、 histogram object (= `Values.len() + Counts.len()`、 `Counts` 欠如時は `Values.len()` のみ) の 3 形態を扱い、 それ以外 (object でも array でも scalar number でもない member、 `Values` を持たない object) は 0 を返します。

`parse()` を通った document はそもそも受理形しか出てきません。 hand-built (`EmfBuilder` 等) で malformed な member を混ぜた場合 ─── 例えば中身に文字列を混ぜた `Value::Array` ─── は、 `metric_numeric_element_len` が array len を返すので **conservative に over-count** します (`samples()` 側は `metric_values()` で reject されて empty fallback)。 結果として `samples_bounded` は reject、 `samples()` は empty で materialize、 という非対称になりますが、 これは「素通り過小評価」 の逆方向 (= 安全側) なので意図的な選択です。 `parse()` を通った document に限れば挙動は一致 (`samples_bounded_matches_samples_for_normal_doc` で担保)。

`histogram の Counts も含めるテスト` (`samples_bounded_counts_histogram_counts_array_in_value_estimate`) で、 `samples()` が `Values` と `Counts` を両方 clone する分も `max_values` で同様に bound されることを確認 (`parse()` は `Values.len() == Counts.len()` を強制するので片方だけ長い document はそもそも入らない、 estimate は同じ長さ分の f64 を両方とも勘定に入れる、 という設計)。

これは「**untrusted input を受け取る境界の API には pre-materialization estimate を必ず置く**」 という形で、 S4 family の他の crate にも順次適用していくつもりです。 S4 Metrics の Gateway 側の入力経路 (バイパスモードで EMF を S3 に書く) で `samples_bounded` を使う予定。

## Gateway TLS は何を選んだか

Gateway 本体は `axum` ですが、 v1.0 まで `axum::serve` で HTTP のみでした。 TLS 対応の選択肢は:

1. `axum-server` + `rustls`
2. `tokio-rustls` で自前 accept ループ
3. リバプロ (`nginx` / `caddy`) を前段に立てさせる ← v1.0 の運用ガイド

v1.1.0 では (1) を選びました。 (3) は ALB と同じ理由で却下、 (2) は axum の graceful shutdown と握手のために必要なボイラープレートが多すぎる。 `axum-server` は `Handle` で graceful shutdown を共有できるので、 SIGTERM → in-flight 完了 → drain という 1.0 でやっていた shutdown シーケンスをそのまま使い回せました。

ACME 経路 (`serve_acme`) では `rustls-acme` の `AxumAcceptor` を `axum-server` に渡し、 TLS-ALPN-01 challenge を accept ループの内側で処理します。 `AcmeState` の stream を tokio task で polling し続ける必要があるので、 spawn して event/error を log しつつドライブ。 transient なエラー (DNS 検証一時失敗など) で serving task が落ちないように、 panic ではなく error log に倒す方針です。

CLI 表面はこれだけ (PEM):

```bash
s4logs serve --tls-cert /etc/s4logs/cert.pem --tls-key /etc/s4logs/key.pem ...
```

ACME:

```bash
s4logs serve \
  --acme-domain logs.example.com \
  --acme-contact ops@example.com \
  --acme-cache-dir /var/lib/s4logs/acme
```

何も指定しなければ HTTP (v1.0 互換)。 シンプルにしました。

## on-disk フォーマットは触っていない (これが一番重要)

v1.0 で「on-disk フォーマットを 1.x で凍結する」 契約を [DESIGN.md §14](https://github.com/abyo-software/s4-logs/blob/main/DESIGN.md) として明文化しています。 具体的には:

- JSONL レコードスキーマ
- S3 キーレイアウト (`{prefix}data/account=.../loggroup=.../dt=.../...`)
- `.s4lts` タイムスタンプサイドカー
- マニフェスト JSON
- 再利用している `s4-codec` の S4IX 索引

これらに触ると 1.x のどのリリースで書いたデータも他の 1.x で読める、 という SemVer の最も実用的な約束が壊れます。 v1.1.0 で抽出した 4 crate も、 v1.1.1 で追加した 2 機能も全部 **境界の付け替えと API 追加だけ**で、 バイナリ表現には一切触れていません。 ObjectStore のラッパも、 EMF パーサも、 シリアライズフォーマットはそのまま。

これは「内部リファクタは minor リリースで好きにやってよい」 という SemVer の余白を、 永続化フォーマットには適用しない、 という運用上の判断です。 OSS としては当たり前に見えるかもしれませんが、 **エラーになる前に CHANGELOG に書く**契約として明文化しています。

```
v1.1.1 ─── No on-disk format change. The 1.x format-freeze contract
(DESIGN.md §14) is intact.
```

## まとめ

v1.1.0 + v1.1.1 はバージョン番号の華やかさのわりに、 ユーザから見えるのは:

- Gateway に `--tls-cert` / `--tls-key` / `--acme-domain` / `--acme-contact` / `--acme-cache-dir` / `--acme-staging` が増えた
- `s4-emf` に `samples_bounded()` が増えた
- 何も変わらない (CLI 後方互換、 ファイル後方互換)

の 3 行だけです。 でも内側は 4 つの crate に分かれて、 S4 Metrics の足場が組まれました。 1 製品を作っている間は YAGNI で済むものが、 ファミリ 2 製品目に着手した瞬間「いまここで切らないと一生切れない」 になる、 という典型例でした。 切り出すなら 2 製品目を作っている時、 3 製品目は遅すぎる、 というのが今回の学びです。

そして「ライブラリに機能はあるが CLI に出ていない」 「untrusted input に対する pre-materialization estimate がない」 のような **中途半端なまま GA を切ってしまった部分を patch リリースで締める** のは、 OSS としての健康のために大事だと改めて思いました。 v1.1.0 リリース直後に気付いた 2 件を、 11 日後の v1.1.1 で完了しました。

リリースの背景:

- **販売元**: abyo software 合同会社
- **ライセンス**: Apache-2.0
- **リポジトリ**: <https://github.com/abyo-software/s4-logs>
- **連絡先**: aws-support@abyo.net

ご質問・提案は GitHub issue に投げてください。 同じ家族の S4 Metrics は近日中にリポジトリを公開予定です。
