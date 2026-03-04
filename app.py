from flask import Flask, render_template, request, redirect, url_for, flash
from flask_socketio import SocketIO, join_room, leave_room, emit
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    login_required,
    logout_user,
    current_user,
)
from passlib.hash import pbkdf2_sha256


app = Flask(__name__)
app.config["SECRET_KEY"] = "change-me-in-production"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

# Используем встроенный режим "threading",
# чтобы не зависеть от eventlet / gevent (меньше проблем с Python 3.13).
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password: str) -> None:
        self.password_hash = pbkdf2_sha256.hash(password)

    def check_password(self, password: str) -> bool:
        return pbkdf2_sha256.verify(password, self.password_hash)


@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))


@app.route("/")
@login_required
def index():
    username = current_user.username
    room = request.args.get("room", "")
    return render_template("index.html", username=username, room=room)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        if not username or not password:
            error = "Имя пользователя и пароль обязательны."
        elif len(password) < 4:
            error = "Пароль должен быть не короче 4 символов."
        elif password != password2:
            error = "Пароли не совпадают."
        elif User.query.filter_by(username=username).first():
            error = "Пользователь с таким именем уже существует."
        else:
            user = User(username=username)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            flash("Регистрация прошла успешно.", "success")
            return redirect(url_for("index"))

    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            error = "Неверное имя пользователя или пароль."
        else:
            login_user(user)
            flash("Вы вошли в систему.", "success")
            return redirect(url_for("index"))

    return render_template("login.html", error=error)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@socketio.on("join")
def handle_join(data):
    username = data.get("username")
    room = data.get("room")

    if not username or not room:
        return

    join_room(room)
    emit(
        "system_message",
        {"message": f"{username} вошёл в комнату {room}."},
        room=room,
    )


@socketio.on("leave")
def handle_leave(data):
    username = data.get("username")
    room = data.get("room")

    if not username or not room:
        return

    leave_room(room)
    emit(
        "system_message",
        {"message": f"{username} вышел из комнаты {room}."},
        room=room,
    )


@socketio.on("send_message")
def handle_send_message(data):
    username = data.get("username")
    room = data.get("room")
    message = data.get("message", "").strip()

    if not username or not room or not message:
        return

    emit(
        "new_message",
        {"username": username, "message": message},
        room=room,
    )


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    socketio.run(app, host="0.0.0.0", port=5000)

