#main server 
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from os import path
from flask_login import LoginManager
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect 
import os
from dotenv import load_dotenv
from .proxy import TorProxy
from .config import SOCKS_PORT, HIDDEN_SERVICE_URL 
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()
DB_NAME = "database.db"
SOCKS_PORT = int(os.getenv("TOR_SOCKS_PORT"))
HIDDEN_SERVICE_URL = os.getenv("TOR_HIDDEN_SERVICE_URL")

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

db = SQLAlchemy()
bcrypt = Bcrypt()
csrf = CSRFProtect()

def create_app():
    app = Flask(__name__)
    limiter.init_app(app)

    CORS(app, resources={
      r"/proxy/*": {"origins": "https://127.0.0.1:5000"}
    })
    app.config['SECRET_KEY'] = os.getenv('FLASK_MAIN_SECRET_KEY')
    app.config['SECRET_ID_CARD_SALT'] = os.getenv('SECRET_ID_CARD_SALT')
    app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_NAME}'
    app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER')
    app.config['MAIL_PORT'] = os.getenv('MAIL_PORT')
    app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS')
    app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
    app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')
    app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER')
    app.config['RECAPTCHA_PUBLIC_KEY']  = os.getenv('RECAPTCHA_SITE_KEY')
    app.config['RECAPTCHA_PRIVATE_KEY'] = os.getenv('RECAPTCHA_SECRET_KEY')

    db.init_app(app)
    bcrypt.init_app(app)
    csrf.init_app(app)

    
    from .views import views
    from .auth import auth
    from .models import User

    app.register_blueprint(views,url_prefix='/')
    app.register_blueprint(auth,url_prefix='/')

    csrf.exempt('views.cast_vote')
    tor_proxy = TorProxy()
    #tor_proxy.session.verify = False

    create_database(app)

    login_manager = LoginManager()
    login_manager.login_view = 'auth.login'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(id):
        return User.query.get(int(id))
    
    if tor_proxy.check_tor_connection():
        print("Tor з'єднання успішно встановлено!")
    else:
        print("УВАГА: Tor з'єднання не встановлено!")
        print("Переконайтеся, що Tor запущений на порту", SOCKS_PORT)
        print("Анонімний канал не буде працювати!")
   
    return app

def create_database(app): 
    if not path.exists('website/' + DB_NAME):
        with app.app_context():  
            db.create_all()
        print('Created Database')