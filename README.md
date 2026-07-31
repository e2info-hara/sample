# sample

セキュリティチェック・脆弱性検出の練習用リポジトリです。

## 構成

| パス | 説明 |
|------|------|
| `.cursorrules` | Cursor 用プロジェクトルール |
| `.gitignore` | Git 除外設定 |
| `vulnerable-app/` | 意図的に脆弱性を含む Flask サンプルアプリ |

## 脆弱性サンプルアプリの起動

```bash
cd vulnerable-app
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

ブラウザで http://localhost:5000 を開いてください。

## 含まれる脆弱性

| エンドポイント | 脆弱性 | 説明 |
|----------------|--------|------|
| `/search` | 反射型 XSS | 検索キーワードをエスケープせず HTML に出力 |
| `/login` | SQL インジェクション | 文字列連結で SQL クエリを構築 |
| `/ping` | コマンドインジェクション | `os.popen()` に未検証のホスト名を渡す |
| `/file` | パストラバーサル | ユーザー入力をファイルパスに直接使用 |

## 注意

このアプリは**教育・セキュリティテスト目的のみ**で使用してください。本番環境やインターネットに公開しないでください。
