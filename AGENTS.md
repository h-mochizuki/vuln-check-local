# vuln-check-local の開発ルール

## 変更の進め方

- 変更はブランチを切って PR にする。`main` へ直接 push しない。マージはユーザーが行う。
- コミットメッセージは英語で書く。README は日本語で書く。
- vuln-digest-ja の変更も必要で、マージの順番に決まりがある場合は、PR の本文に書く。

## 守ること

- `vuln_check.py` は、1 つのファイルだけで動くようにする。Python の標準ライブラリだけを使い、依存を増やさない。
- Python 3.9 以上、Linux（Ubuntu・RHEL）と Windows で動くようにする。
- 調べた環境の情報（パッケージ、依存関係、パスなど）を外部に送らない。
- 優先度は vuln-digest-ja のデータの `priority` をそのまま使い、こちらで計算し直さない。

## テスト

```bash
python3 -m unittest discover -s tests
```

PR では、Python 3.9・3.13（Ubuntu）と 3.12（Windows）で実行される。手元で確かめていない版や OS は、未検証として報告する。

## リリース

- 配布されるのは、`v1.2.3` の形のタグを push して作ったリリースだけである。タグの push は、ユーザーが依頼した場合だけ行う。手順は [README.md](README.md#リリース) に従う。
- `__version__` はリリース時に自動で書き換わる。手で変えない。

## GitHub Actions

- 使う Action は commit SHA で固定し、`# vX.Y.Z` を添える。
