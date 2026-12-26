import os
import secrets
from functools import wraps
from hmac import compare_digest

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///collections.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
# Set SECRET_KEY in the environment in production. The random fallback keeps
# local development working, but sessions reset whenever the app restarts.
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Enable when serving over HTTPS: SESSION_COOKIE_SECURE=1
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE") == "1"
db = SQLAlchemy(app)


# User model
class Users(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False, unique=True)
    # Stores a Werkzeug password hash, never the plaintext password.
    password = db.Column(db.String(255), nullable=False)
    collections = db.relationship("Collection", backref="user", lazy=True)


# Collection model
class Collection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    items = db.relationship(
        "CollectionItem", backref="collection", lazy=True, cascade="all, delete-orphan"
    )


# Item model
class CollectionItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50))
    value = db.Column(db.String(50))
    tag = db.Column(db.String(50))
    description = db.Column(db.Text)
    collection_id = db.Column(
        db.Integer, db.ForeignKey("collection.id"), nullable=False
    )


with app.app_context():
    db.create_all()


# --- CSRF protection -------------------------------------------------------
# Every POST form must include the session's CSRF token:
#   <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
@app.context_processor
def inject_csrf_token():
    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(32)
        return session["_csrf_token"]

    return {"csrf_token": csrf_token}


@app.before_request
def validate_csrf_token():
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("_csrf_token", "")
        if not expected or not compare_digest(expected, supplied):
            abort(400, "Invalid or missing CSRF token.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def get_owned_collection(collection_id):
    collection = Collection.query.get_or_404(collection_id)
    if collection.user_id != session["user_id"]:
        abort(403)
    return collection


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/delete/<int:coll_id>", methods=["POST"])
@login_required
def delete(coll_id):
    collection = get_owned_collection(coll_id)
    db.session.delete(collection)  # items are removed via cascade
    db.session.commit()
    return redirect(url_for("userhome"))


@app.route("/delete_item/<int:item_id>", methods=["POST"])
@login_required
def delete_item(item_id):
    item = CollectionItem.query.get_or_404(item_id)
    if item.collection.user_id != session["user_id"]:
        abort(403)
    collection_id = item.collection_id
    db.session.delete(item)
    db.session.commit()
    return redirect(url_for("view_collection", collection_id=collection_id))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = Users.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            session.clear()
            session["user_id"] = user.id
            return redirect(url_for("userhome"))
        if (
            user
            and not user.password.startswith(("scrypt:", "pbkdf2:"))
            and compare_digest(user.password, password)
        ):
            # Legacy account created before password hashing: the stored value
            # is still plaintext. Upgrade it to a hash on this login.
            user.password = generate_password_hash(password)
            db.session.commit()
            session.clear()
            session["user_id"] = user.id
            return redirect(url_for("userhome"))
        flash("Login failed. Check credentials.", "error")
    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or len(password) < 8:
            flash("Choose a username and a password of at least 8 characters.", "error")
            return redirect(url_for("signup"))
        check = Users.query.filter_by(username=username).first()
        if check:
            flash("Username already exists. Please choose a different one.", "error")
            return redirect(url_for("signup"))
        user = Users(username=username, password=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        session.clear()
        session["user_id"] = user.id
        return redirect(url_for("userhome"))
    return render_template("signup.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/userhome")
@login_required
def userhome():
    user = Users.query.get_or_404(session["user_id"])
    return render_template("userhome.html", collections=user.collections, user=user)


@app.route("/view_collection/<int:collection_id>")
@login_required
def view_collection(collection_id):
    collection = get_owned_collection(collection_id)
    return render_template("collections.html", collection=collection)


@app.route("/add_to_collection/<int:collection_id>", methods=["POST"])
@login_required
def add_to_collection(collection_id):
    collection = get_owned_collection(collection_id)
    item = CollectionItem(
        name=request.form["name"],
        category=request.form["category"],
        value=request.form["value"],
        description=request.form["description"],
        tag=request.form["tag"],
        collection_id=collection.id,
    )
    db.session.add(item)
    db.session.commit()
    return redirect(url_for("view_collection", collection_id=collection_id))


@app.route("/add_collection", methods=["POST"])
@login_required
def add_collection():
    collection = Collection(
        name=request.form["title"],
        user_id=session["user_id"],
    )
    db.session.add(collection)
    db.session.commit()
    return redirect(url_for("userhome"))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
