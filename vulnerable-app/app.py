"""
意図的に脆弱性を含むサンプル Web アプリ（教育・セキュリティチェック用）

含まれる脆弱性:
  - SQL インジェクション
  - 反射型 XSS
  - コマンドインジェクション
  - パストラバーサル

本番環境では使用しないこと。
"""

import os
import sqlite3

from flask import Flask, g, render_template_string, request

app = Flask(__name__)
# 脆弱性: ハードコードされたシークレットキー
app.secret_key = "insecure-dev-secret-key-12345"
app.config["DEBUG"] = True

DATABASE = os.path.join(os.path.dirname(__file__), "users.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DATABASE)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', 'admin123')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO users (id, username, password) VALUES (2, 'guest', 'guest')"
    )
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return """
    <h1>脆弱性サンプルアプリ</h1>
    <ul>
        <li><a href="/search">検索 (XSS)</a></li>
        <li><a href="/login">ログイン (SQLi)</a></li>
        <li><a href="/ping">Ping (コマンドインジェクション)</a></li>
        <li><a href="/file">ファイル表示 (パストラバーサル)</a></li>
    </ul>
  """


# 脆弱性: 反射型 XSS - ユーザー入力をエスケープせず HTML に出力
@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template_string(
        """
    <h1>検索結果</h1>
    <form method="get">
        <input name="q" value="{{ query }}">
        <button type="submit">検索</button>
    </form>
    <p>検索キーワード: {{ query|safe }}</p>
    """,
        query=query,
    )


# 脆弱性: SQL インジェクション - 文字列連結でクエリを構築
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()
        # 危険: パラメータ化されていないクエリ
        sql = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            row = db.execute(sql).fetchone()
            if row:
                message = f"ログイン成功: ようこそ {row['username']} さん"
            else:
                message = "ログイン失敗: ユーザー名またはパスワードが違います"
        except Exception as e:
            message = f"エラー: {e}"

    return f"""
    <h1>ログイン</h1>
    <form method="post">
        <label>ユーザー名: <input name="username"></label><br>
        <label>パスワード: <input name="password" type="password"></label><br>
        <button type="submit">ログイン</button>
    </form>
    <p>{message}</p>
    <p><a href="/">戻る</a></p>
    """


# 脆弱性: コマンドインジェクション - ユーザー入力をシェルに渡す
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # 危険: os.system に未検証の入力を渡している
    output = os.popen(f"ping -c 1 {host}").read()
    return f"""
    <h1>Ping</h1>
    <form method="get">
        <label>ホスト: <input name="host" value="{host}"></label>
        <button type="submit">実行</button>
    </form>
    <pre>{output}</pre>
    <p><a href="/">戻る</a></p>
    """


# 脆弱性: パストラバーサル - ユーザー入力をファイルパスに直接使用
@app.route("/file")
def read_file():
    filename = request.args.get("name", "sample.txt")
    base_dir = os.path.join(os.path.dirname(__file__), "files")
    # 危険: ../ 等のパストラバーサルが可能
    filepath = os.path.join(base_dir, filename)
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        content = f"ファイル読み込みエラー: {e}"

    return f"""
    <h1>ファイル表示</h1>
    <form method="get">
        <label>ファイル名: <input name="name" value="{filename}"></label>
        <button type="submit">表示</button>
    </form>
    <pre>{content}</pre>
    <p><a href="/">戻る</a></p>
    """


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
