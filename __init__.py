from flask import Flask
from flask_login import LoginManager
import os

# 获取项目根目录的绝对路径
basedir = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))

app = Flask(__name__, template_folder=os.path.join(basedir, 'templates'))
app.config.from_object('app.config.Config')

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

from app.models.models import User

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

from app import routes
