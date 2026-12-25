# vuln-check-local

[vuln-digest-ja](https://github.com/h-mochizuki/vuln-digest-ja) が毎日公開している脆弱性まとめ（`data/YYYY-MM-DD.json`）と、[endoflife.date](https://endoflife.date/) のサポート期限の情報を取得し、**ローカル環境の中で**照合するスクリプトです。

- **脆弱性**: 直近の新着脆弱性が、手元の依存関係・インストール済みパッケージに該当するか
- **EOL（サポート終了）**: 使っている OS・言語ランタイム・フレームワーク・ミドルウェアが、サポート終了済み・まもなく終了・古いバージョンでないか

- 環境の情報（インストール済みパッケージや依存関係）は**どこにも送信しません**。ネットワークに出るのは、公開済みの脆弱性データと EOL データ（endoflife.date）の取得だけです。
- Python 標準ライブラリだけで動くので、各環境でそのまま実行できます。

## 使い方

```bash
# 最新のリリースの版を調べ、その版のファイルをダウンロードしてチェックサムを確かめる
repo=https://github.com/h-mochizuki/vuln-check-local
tag=$(curl -sSfLI -o /dev/null -w '%{url_effective}' "$repo/releases/latest" | sed 's#.*/##')
curl -sSfL -O "$repo/releases/download/$tag/vuln_check.py" -O "$repo/releases/download/$tag/vuln_check.py.sha256"
sha256sum -c vuln_check.py.sha256

# プロジェクトのディレクトリを指定して実行（既定: カレントディレクトリ、直近7日分）
python3 vuln_check.py ~/projects
```

Windows は [Windows（PowerShell）](#windowspowershell) を見てください。

### 配布と版

- 配るのは、タグを打って作ったリリースの `vuln_check.py` だけです（main に push しただけのものは配られません）。上の手順は、`releases/latest` から最新の版（例: `v1.1.0`）を調べ、2つのファイルをその版から取ります。README をリリースのたびに書き換える必要はありません。
- `releases/latest/download/...` で2つのファイルを別々に取ると、リリースの直後（1〜2分ほど）は、片方だけが新しい版から取られてチェックサムが一致しないことがあります。そのため、版を先に1回だけ調べています。
- 版を固定したい場合は、上の `tag=$(...)` の行を `tag=v1.1.0` のように書き換えてください。版の一覧は [Releases](https://github.com/h-mochizuki/vuln-check-local/releases) にあります。
- `python3 vuln_check.py --version` で、手元の版を確かめられます（main から直接取ったものは `dev` と表示されます）。
- `sha256sum -c` で分かるのは、ダウンロードが壊れたり途中で差し替えられたりしていないことまでです。このリポジトリの GitHub Actions で作られたものかどうかまで確かめるには、[GitHub CLI](https://cli.github.com/) で来歴（attestation）を確かめてください。

  ```bash
  gh attestation verify vuln_check.py --repo h-mochizuki/vuln-check-local
  ```

  `gh attestation` は gh 2.49.0 以上で使えます。Ubuntu の apt で入る gh（24.04 では 2.45.0）は古く、このコマンドがありません。その場合は来歴の確認は省き、チェックサムの確認だけで使ってかまいません。

| オプション | 説明 |
|---|---|
| `--days N` | 直近 N 日分のまとめと照合する（既定: 7）。その間に悪用の確認などの続報が出た、以前の項目も照合する |
| `--no-system` | OS・ランタイム・apt / rpm / pip のインストール済みパッケージを調べない |
| `--no-eol` | EOL の判定を行わない |
| `--eol-warn-days N` | EOL まで N 日以内のものを「まもなく EOL」とする（既定: 180） |
| `--no-osv` | OSV-Scanner があっても実行しない |
| `--claude` | 「要確認」の候補を、ローカルの `claude` コマンドで絞り込む（ツールは使わせません） |
| `--json` | 結果を JSON で出力する |
| `--data-dir DIR` | データを取得せず、手元の `YYYY-MM-DD.json` を使う |

Python の仮想環境を調べるときは、その環境の Python で実行してください（例: `.venv/bin/python vuln_check.py .`）。`pip list` との照合がその環境で行われます。OSV-Scanner がある場合は、実際にインストールされているバージョン（`pip freeze`）での照合も行います。`requirements.txt` の `>=` などの範囲指定は下限の値で照合されるため、誤検知を含むことがあります。

### 結果の見方

| 区分 | 内容 | 対応の目安 |
|---|---|---|
| ■ 該当 | まとめに載った脆弱性に、パッケージ名とバージョン範囲で該当した | 修正バージョンへ更新する |
| ■ 要確認 | まとめの製品名と、インストール済みのパッケージ名が一致した（バージョンは未確認） | 製品とバージョンを確かめる（`--claude` で絞り込める） |
| ■ EOL（サポート終了） | OS・ランタイム・フレームワーク・ミドルウェアのサポート状況 | 🔴・🟠 は更新を計画する |
| ■ OSV-Scanner | 既知の脆弱性すべてとの照合（インストールされている場合） | 修正バージョンへ更新する |

終了コードは、脆弱性の「該当」または「EOL 済み」が1件以上あれば `1`、なければ `0` です。ただし、OS のパッケージ（apt・rpm や `/usr/bin` のランタイム）と、範囲指定の下限で判定したものの「EOL 済み」は、表示はしますが終了コードには含めません。cron などで使えます。

### 優先度と印

優先度は、まとめ（vuln-digest-ja）が「悪用の状況 → 攻撃のしやすさ → 深刻さ」の順に見て決めたものです。条件は [まとめの読み方](https://h-mochizuki.github.io/vuln-digest-ja/how-to-read.html#priority) にあります。CVSS が高いだけでは「中」になります。「中」は対応不要という意味ではないので、該当したら通常の更新の中で対応してください。

| 印 | 意味 |
|---|---|
| 🚨悪用を確認 | CISA KEV に掲載、または CISA の評価（SSVC）で悪用が確認されている |
| 💥PoC | PoC（実証コード）が公開されている |
| 🇯🇵注意喚起 | JPCERT/CC・IPA が国内向けに注意を呼びかけている |
| ⚠️CVSS 9.0 以上 | 深刻度が最も高い区分。優先度が「中」でも、早めに確かめる |
| 📈EPSS上昇 | 載せたあとで EPSS が上がり、優先度が引き上げられた |

載せたあとで悪用の確認などの続報が出た項目には、「続報」の行にその日付と内容が出ます。優先度と、🚨・💥PoC の印にも反映されます。

## OS ごとの実行方法

Python 3.9 以上が必要です（`poetry.lock` / `uv.lock` の読み取りは 3.11 以上）。

| OS | Python | 調べられるもの |
|---|---|---|
| Ubuntu / Debian | 標準の `python3` | すべて |
| RHEL 9 系（Rocky、Alma を含む） | 標準の `python3`（3.9） | すべて |
| RHEL 8 系 | `python3.11` などを追加で入れる（標準の `python3` は 3.6 のため動きません） | すべて |
| Windows | python.org 版または winget 版の Python | ロックファイル、pip、言語ランタイム（PATH 上とプロジェクトの指定）、コンテナ（OS 自体の EOL は判定しません） |

### Ubuntu / Debian

[使い方](#使い方)の手順でダウンロードし、標準の `python3` で実行します。

```bash
python3 vuln_check.py ~/projects
```

- OSV-Scanner を使う場合は、Homebrew があれば `brew install osv-scanner`、なければ [リリースページ](https://github.com/google/osv-scanner/releases)から `osv-scanner_linux_amd64` をダウンロードして PATH の通った場所に置いてください。

### RHEL

[使い方](#使い方)の手順でダウンロードしてから実行します。

```bash
# RHEL 9 系: 標準の python3 で動きます
python3 vuln_check.py ~/projects

# RHEL 8 系: 標準の python3 は 3.6 なので、3.9 以上を入れて使います
sudo dnf install -y python3.11
python3.11 vuln_check.py ~/projects
```

- rpm でインストールしたパッケージ（httpd、nginx、MariaDB など）も、`rpm -qa` で調べます。
- RHEL の AppStream のパッケージは、Red Hat がバックポートで修正するため、本家の EOL を過ぎていても終了コードの対象外です。ただし、AppStream は OS より先にサポートが終わることがあるので、[Red Hat Enterprise Linux Application Streams Life Cycle](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle) もあわせて確認してください。
- OSV-Scanner を使う場合は、[リリースページ](https://github.com/google/osv-scanner/releases)から `osv-scanner_linux_amd64` をダウンロードして PATH の通った場所に置いてください。

### Windows（PowerShell）

```powershell
# Python と OSV-Scanner（任意）を入れる
winget install Python.Python.3.12
winget install Google.OSVScanner

# 最新のリリースの版を調べ、その版のファイルをダウンロードしてチェックサムを確かめる
$repo = "https://github.com/h-mochizuki/vuln-check-local"
$tag = (curl.exe -sSfLI -o NUL -w '%{url_effective}' "$repo/releases/latest").Split("/")[-1]
$base = "$repo/releases/download/$tag"
curl.exe -sSfL -O "$base/vuln_check.py" -O "$base/vuln_check.py.sha256"
if ((Get-FileHash vuln_check.py).Hash -ne (Get-Content vuln_check.py.sha256).Split(" ")[0]) { throw "チェックサムが一致しません" }

# 実行する
py -X utf8 vuln_check.py C:\work\project

# 仮想環境を調べる場合は、その環境の Python で実行する
C:\work\project\.venv\Scripts\python.exe -X utf8 vuln_check.py C:\work\project
```

- winget でインストールした直後は、**PowerShell を開き直してから**実行してください（開いたままの PowerShell には PATH が反映されず、`py` が見つからないことがあります）。
- `py` がない環境（Microsoft Store 版の Python など）では、`py` の代わりに `python` を使ってください。
- `-X utf8` を付けると、結果の絵文字（🔴 など）も正しく表示・保存できます。付けない場合、表示できない文字は `?` になります。
- PowerShell のパイプ（`irm ... | py -`）で直接実行すると文字化けすることがあるため、ダウンロードしてから実行してください。
- Windows 自体のバージョンの EOL は判定しません（apt / rpm もないため調べません）。

## 照合する対象

| 対象 | 照合方法 | 結果の扱い |
|---|---|---|
| ロックファイル: `package-lock.json` `npm-shrinkwrap.json` `yarn.lock` `pnpm-lock.yaml` `requirements*.txt`（`==` で固定したもののみ） `poetry.lock` `uv.lock` `Pipfile.lock` `go.mod` `composer.lock` `pom.xml` `build.gradle(.kts)` `gradle.lockfile` | GitHub Advisory のパッケージ名と影響バージョン範囲 | **該当** |
| システム: `pip list` | 同上 | **該当** |
| システム: apt（`dpkg-query`）・rpm（`rpm -qa`）・pip | CISA KEV / JVN の製品名と、パッケージ名が一致するか | **要確認**（バージョンは見ていない） |
| 　〃（要確認のうち apt・rpm のもの） | パッケージの変更履歴（apt は `/usr/share/doc/<名前>/changelog.Debian.gz`、rpm は `rpm -q --changelog`）に、その脆弱性のすべての CVE 番号が書かれているか。apt でパッケージ自体に変更履歴がない場合（`python3` など）は、依存先（`python3.12` など）の変更履歴も見る | **修正済み**（ディストリビューションが修正を取り込み済み） |

製品名の照合では、別の製品の名前の一部として出てくる語は使いません。たとえば「MySQL Connector/Python」「Azure SDK for Python」「Python bindings」の `python` は Python 本体とは照合しません（`/` の後ろ、`for` の後ろ、`SDK` `bindings` `library` `module` `extension` `wrapper` `plugin` `add-on` `driver` `connector` `client` `adapter` の前の語）。また、`file` `time` `make` `patch` など普通の英単語と同じ名前の OS パッケージは、製品名がその単語だけ（「GNU」は除く）のときにだけ照合します（「Http File Server」「HiRDB/Run Time」では一致としません）。

`node_modules` `.venv` `vendor` `build` `dist` `fixtures` などのディレクトリは探索しません。結果の冒頭の「解析したファイル」に、読み取ったファイルと件数が出ます。

OSV-Scanner には、見つけたファイルのうち OSV-Scanner が読めるもの（上の表から `build.gradle(.kts)` を除いたもの）を1つずつ渡します。`build.gradle` だけの Gradle プロジェクトは、`gradle.lockfile` を作ると OSV-Scanner でも調べられます。

## EOL の判定

| 対象 | 調べるもの |
|---|---|
| OS | `/etc/os-release`（Ubuntu、Debian、RHEL、Rocky、Alma、Amazon Linux、Alpine など） |
| 言語ランタイム（PATH 上） | `python3` `node` `go` `php` `ruby` `java` のバージョン（Java はベンダーも判定） |
| 言語ランタイム（プロジェクトの指定） | `.nvmrc` `.node-version` `package.json` の `engines.node`、`.python-version` `pyproject.toml` の `requires-python`、`go.mod` の `go` / `toolchain`、`pom.xml` の `maven.compiler.release` / `java.version` など、`build.gradle(.kts)` の toolchain / `sourceCompatibility` と gradle-node-plugin の `node { version = ... }`、`.ruby-version` `.java-version`、`.tool-versions`（asdf / mise） |
| ライブラリ・フレームワーク | 「照合する対象」のロックファイルから。Django、Spring Boot、React、Angular、Vue、Laravel、Express、NumPy など |
| ミドルウェア | apt・rpm のパッケージ（PostgreSQL、MySQL、MariaDB、nginx、httpd、Redis など） |
| コンテナ | `Dockerfile` の `FROM`、`docker-compose.yml` の `image:`（例: `node:16-alpine` → Node.js 16） |

| 判定 | 意味 |
|---|---|
| 🔴 EOL 済み | サポートが終了している。更新を検討する |
| 🟠 まもなく EOL | `--eol-warn-days` 日以内にサポートが終了する |
| 🟡 サポート中だが古い | 通常サポートが終了している（セキュリティ修正のみ）か、同じ系列に新しいバージョンがある |
| ✅ 問題なし | |

- PATH 上のランタイムと、プロジェクトの指定は別々に判定します。たとえば PATH 上は Node.js 22 でも、`.nvmrc` が 16 なら両方が出ます（同じバージョンなら1行にまとめます）。
- `>=3.9` や `^18` のような範囲指定は、下限のバージョンで判定します。範囲指定の下限は互換性の宣言であることが多いため、「EOL 済み」でも終了コードには含めません。
- `21` や `node:16-alpine` のように系列までしか指定していないものは、パッチ版の新旧は判定しません（EOL かどうかだけを見ます）。
- Java のバージョン指定はベンダーがわからないため、Eclipse Temurin の期限で判定します。
- gradle-node-plugin（`com.github.node-gradle.node`）で `download = true` にしている場合、Gradle は `node { version = ... }` の Node.js をダウンロードして npm を動かします。PATH に `node` がない環境でも、この指定で実際に使われる Node.js を判定できます。
- EOL データ（約3MB）は1日1回取得し、`~/.cache/vuln-check-local/` に保存します。取得できないときは古いキャッシュを使います。
- OSV-Scanner には `--x-flag-deprecated-packages` を付けて実行し、パッケージ管理側で非推奨にされたバージョンも報告します。

## 制限事項

- 「該当」「要確認」で照合できるのは、**まとめに載った脆弱性だけ**です。まとめは直近の新着で、JVN は CVSS 7.0 以上（JPCERT/CC 調整分は CVSS によらず）、GitHub Advisory は High 以上に絞られています。まとめで「続報」として載せたものと、「上限を超えた項目（要約なし）」として載せたものも照合します（要約なしの項目には「（まとめでは要約なし）」と付きます）。優先度は、まとめが各項目に付けたもの（`priority`）をそのまま使います（→ [優先度と印](#優先度と印)）。`--days` の日数は、まとめのレポートの日付で数えます。それより前に載った項目も、期間内に悪用の確認などの続報（KEV への追加・SSVC・EPSS の上昇）が出ていれば照合します。依存関係にある既知の脆弱性をすべて調べたい場合は、[OSV-Scanner](https://google.github.io/osv-scanner/) をインストールしてください。インストールされていれば、このスクリプトが一緒に実行します。
- バージョン比較は semver / PEP 440 / Go の一般的な形式に合わせた近似です。
- EOL を判定できるのは endoflife.date に載っている製品（約490）だけです。EOL を宣言していない小さなライブラリは判定できません（非推奨にされていれば OSV-Scanner が報告します）。
- タグのない（`latest`）コンテナイメージや、`${VAR}` を使った指定は判定しません。
- apt / rpm のパッケージは、ディストリビューションが修正を古いバージョンに取り込む（バックポートする）ことがあります。変更履歴に CVE 番号が書かれていれば「修正済み」に分けますが、書かれていない修正もあるため、残った「要確認」の項目は Ubuntu CVE Tracker や Red Hat の CVE データベースなどで確認してください。変更履歴はローカルのファイルだけを読み、通信はしません（ドキュメントを削った最小構成のイメージなど、変更履歴がない環境では判定しません）。

## テスト

```bash
python3 -m unittest discover -s tests
```

PR と main への push で、GitHub Actions がテストを実行します（Ubuntu 24.04 の Python 3.9、Ubuntu の Python 3.13、Windows の Python 3.12）。

## リリース

main にマージした commit に、`v1.2.3` の形のタグを打って push します。

```bash
git switch main && git pull
git tag v1.2.3
git push origin v1.2.3
```

GitHub Actions（`.github/workflows/release.yml`）が、テストを通したうえで次を行います。README を書き換える必要はありません。

- `vuln_check.py` の `__version__` をタグの版に書き換えたものと、その SHA256（`vuln_check.py.sha256`）をリリースに添付する
- 来歴（attestation）を付ける（`gh attestation verify` で確かめられる）

ワークフローで使う Actions は commit SHA で固定しており、更新は Dependabot が毎週 PR にまとめて出します。
