from flask import Flask, flash, render_template, request, redirect, url_for, session
import sqlite3
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key:
    raise ValueError("SECRET_KEY environment variable not set")

ph = PasswordHasher()


def get_db_connection():
    conn = sqlite3.connect("data/mesUsers.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    return render_template("login.html")


@app.route("/acceuil")
def acceuil():
    if "user" not in session:
        return redirect(url_for("index"))
    return render_template("acceuil.html", user=session["user"])


@app.route("/login", methods=["POST", "GET"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT username, password, role FROM users WHERE username = ?",
                (username,)
            )
            user = cursor.fetchone()

            if user is None:
                return render_template("erreur.html")

            try:
                ph.verify(user["password"], password)

                session.clear()

                session["user"] = user["username"]
                session["role"] = user["role"]

                return redirect(url_for("acceuil"))

            except VerifyMismatchError:
                return render_template("erreur.html")

            except VerificationError:
                return flash("Erreur de vérification du mot de passe")

        except sqlite3.Error:
            return flash("Erreur base de données")

        finally:
            if conn:
                conn.close()

    return render_template("login.html")


@app.route("/register", methods=["POST", "GET"])
def register():
    if session.get("role") != "admin":
        return redirect(url_for("acceuil"))

    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        email = request.form.get("email")
        role = request.form.get("role", "user")

        if len(username) < 3:
            return "Username trop court"
        if len(password) < 6:
            return "Mot de passe trop court"

        hashed = ph.hash(password)

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
                (username, hashed, email, role)
            )
            conn.commit()
            return redirect(url_for("acceuil"))

        except sqlite3.IntegrityError:
            flash("Utilisateur ou email déjà utilisé")
            return redirect(url_for("register"))

        finally:
            conn.close()

    return render_template("register.html")


@app.route("/compteur")
def compteur():
    if "compteur" not in session:
        session["compteur"] = 0
    session["compteur"] += 1
    return render_template("compteur.html", visites=session["compteur"])


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("index"))

    if session.get("role") != "admin":
        return flash("Accès interdit"), 403

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT username, email FROM users")
        utilisateurs = cursor.fetchall()
        return render_template("dashboard.html", utilisateurs=utilisateurs)

    except sqlite3.Error:
        flash("Erreur base de données")
        return redirect(url_for("acceuil"))

    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    app.run()