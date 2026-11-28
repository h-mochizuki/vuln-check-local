# vuln-check-local

[vuln-digest-ja](https://github.com/h-mochizuki/vuln-digest-ja) が毎日公開している脆弱性まとめ（`data/YYYY-MM-DD.json`）と、[endoflife.date](https://endoflife.date/) のサポート期限の情報を取得し、**ローカル環境の中で**照合するスクリプトです。

- **脆弱性**: 直近の新着脆弱性が、手元の依存関係・インストール済みパッケージに該当するか
- **EOL（サポート終了）**: 使っている OS・言語ランタイム・フレームワーク・ミドルウェアが、サポート終了済み・まもなく終了・古いバージョンでないか

- 環境の情報（インストール済みパッケージや依存関係）は**どこにも送信しません**。ネットワークに出るのは、公開済みの脆弱性データと EOL データ（endoflife.date）の取得だけです。
- Python 標準ライブラリだけで動くので、各環境でそのまま実行できます。

## 使い方

```bash
# プロジェクトのディレクトリを指定して実行（既定: カレントディレクトリ、直近7日分）
python3 vuln_check.py ~/projects

# インストールせずに実行する場合
curl -sSL https://raw.githubusercontent.com/h-mochizuki/vuln-check-local/main/vuln_check.py | python3 - ~/projects
```

| オプション | 説明 |
|---|---|
| `--days N` | 直近 N 日分のまとめと照合する（既定: 7） |
| `--no-system` | OS・ランタイム・apt / pip のインストール済みパッケージを調べない |
| `--no-eol` | EOL の判定を行わない |
| `--eol-warn-days N` | EOL まで N 日以内のものを「まもなく EOL」とする（既定: 180） |
| `--no-osv` | OSV-Scanner があっても実行しない |
| `--claude` | 「要確認」の候補を、ローカルの `claude` コマンドで絞り込む（ツールは使わせません） |
| `--json` | 結果を JSON で出力する |
| `--data-dir DIR` | データを取得せず、手元の `YYYY-MM-DD.json` を使う |

Python の仮想環境を調べるときは、その環境の Python で実行してください（例: `.venv/bin/python vuln_check.py .`）。`pip list` との照合がその環境で行われます。OSV-Scanner がある場合は、実際にインストールされているバージョン（`pip freeze`）での照合も行います。`requirements.txt` の `>=` などの範囲指定は下限の値で照合されるため、誤検知を含むことがあります。

終了コードは、脆弱性の「該当」または「EOL 済み」が1件以上あれば `1`、なければ `0` です。ただし、OS のパッケージ（apt や `/usr/bin` のランタイム）の「EOL 済み」は、OS のサポート期間中はディストリビューションが修正を提供するため、表示はしますが終了コードには含めません。cron などで使えます。

## 照合する対象

| 対象 | 照合方法 | 結果の扱い |
|---|---|---|
| ロックファイル: `package-lock.json` `yarn.lock` `pnpm-lock.yaml` `requirements*.txt`（`==` で固定したもののみ） `poetry.lock` `uv.lock` `Pipfile.lock` `go.mod` `composer.lock` `pom.xml` `build.gradle(.kts)` | GitHub Advisory のパッケージ名と影響バージョン範囲 | **該当** |
| システム: `pip list` | 同上 | **該当** |
| システム: apt（`dpkg-query`）・pip | CISA KEV / JVN の製品名と、パッケージ名が一致するか | **要確認**（バージョンは見ていない） |

`node_modules` `.venv` `vendor` `fixtures` などのディレクトリは探索しません。

## EOL の判定

| 対象 | 調べるもの |
|---|---|
| OS | `/etc/os-release`（Ubuntu、Debian、RHEL、Rocky、Alma、Amazon Linux、Alpine など） |
| 言語ランタイム | `python3` `node` `go` `php` `ruby` `java` のバージョン（Java はベンダーも判定） |
| ライブラリ・フレームワーク | 上のロックファイルに加え、`composer.lock` `pom.xml` `build.gradle(.kts)`。Django、Spring Boot、React、Angular、Vue、Laravel など |
| ミドルウェア | apt のパッケージ（PostgreSQL、MySQL、nginx、Redis など） |
| コンテナ | `Dockerfile` の `FROM`、`docker-compose.yml` の `image:`（例: `node:16-alpine` → Node.js 16） |

| 判定 | 意味 |
|---|---|
| 🔴 EOL 済み | サポートが終了している。更新を検討する |
| 🟠 まもなく EOL | `--eol-warn-days` 日以内にサポートが終了する |
| 🟡 サポート中だが古い | 通常サポートが終了している（セキュリティ修正のみ）か、同じ系列に新しいバージョンがある |
| ✅ 問題なし | |

- EOL データ（約3MB）は1日1回取得し、`~/.cache/vuln-check-local/` に保存します。取得できないときは古いキャッシュを使います。
- OSV-Scanner には `--x-flag-deprecated-packages` を付けて実行し、パッケージ管理側で非推奨にされたバージョンも報告します。

## 制限事項

- 照合できるのは、**まとめに載った脆弱性だけ**です。まとめは、直近の新着で、かつ JVN は CVSS 7.0 以上、GitHub Advisory は High 以上のものに絞られています。依存関係にある既知の脆弱性をすべて調べたい場合は、[OSV-Scanner](https://google.github.io/osv-scanner/) をインストールしてください。インストールされていれば、このスクリプトが一緒に実行します。
- バージョン比較は semver / PEP 440 / Go の一般的な形式に合わせた近似です。
- EOL を判定できるのは endoflife.date に載っている製品（約490）だけです。EOL を宣言していない小さなライブラリは判定できません（非推奨にされていれば OSV-Scanner が報告します）。
- タグのない（`latest`）コンテナイメージや、`${VAR}` を使った指定は判定しません。
- apt のパッケージは、ディストリビューションが修正を古いバージョンに取り込む（バックポートする）ことがあります。「要確認」の項目は、Ubuntu CVE Tracker などで確認してください。

## テスト

```bash
python3 -m unittest discover -s tests
```
