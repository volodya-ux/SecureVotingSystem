from flask import Blueprint, render_template, redirect, url_for, flash
from flask_login import login_user, current_user, login_required, logout_user
from . import db, bcrypt
from .models import User
from .forms import LoginForm, RegistrationForm, DocumentUploadForm
import hashlib
import hashlib
import hmac
from flask import current_app
from .email_utils import generate_verification_token, confirm_verification_token, send_verification_email
import os
from datetime import datetime
from werkzeug.utils import secure_filename
from datetime import timezone
from . import limiter

auth = Blueprint('auth', __name__)

#автоматичний редірект на основну сторінку якщо користувач не залогінений

def hash_id_card(id_card: str) -> str:
    salt = current_app.config['SECRET_ID_CARD_SALT']
    return hmac.new(salt.encode(), id_card.encode(), hashlib.sha256).hexdigest()

@limiter.limit("10 per minute")
@auth.route('/sign-up', methods=['GET', 'POST'])
def sign_up():
    form = RegistrationForm()
    if form.validate_on_submit():
        email = form.email.data
        idCard = form.id_card_number.data
        password = form.password.data
        #hashed_id_card = hashlib.sha256(idCard.encode()).hexdigest()
        hashed_id_card = hash_id_card(idCard)


        user_by_email  = User.query.filter_by(email=email).first()
        user_by_id_card = User.query.filter_by(id_card_number=hashed_id_card).first()


       
        if user_by_email or user_by_id_card:
            flash('Такий користувач вже використовується.', category='error')
        else:
            hashed_password = bcrypt.generate_password_hash(password)
            new_user = User(
            email=email,
            id_card_number=hashed_id_card,
            password=hashed_password
            # email_confirmed=True,
            # id_verification_status='approved',
            # is_admin=True
            )


            db.session.add(new_user)
            db.session.commit()
            token = generate_verification_token(email, current_app.config['SECRET_KEY'])

            if new_user.is_admin:
                flash('Вітаємо! Ваш акаунт успішно створено.', category='success')
                return redirect(url_for('views.admin_home'))

            if send_verification_email(email, token, current_app):
                flash('На вашу електронну пошту надіслано лист для верифікації. Будь ласка, перевірте вашу пошту.', category='success')
            else:
                flash('Виникла помилка при відправці email для верифікації. Спробуйте ще раз.', category='error')
            
            return render_template('verify_reminder.html')

    return render_template("sign_up.html", form=form, user=current_user)


@limiter.limit("20 per minute")
@auth.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and bcrypt.check_password_hash(user.password, form.password.data):
            if not user.email_confirmed:
                flash('Будь ласка, підтвердіть вашу електронну пошту для доступу.', 'warning')
                return render_template('verify_reminder.html')
            
            # 2) якщо документи ще не верифіковані
            if user.email_confirmed and user.id_verification_status == 'pending' and not user.id_verification_image:
                login_user(user, remember=True)
                flash('Вам необхідно завантажити фото вашого ID документа для верифікації.', 'info')
                return redirect(url_for('auth.upload_document'))
            
            # 3) якщо документи на перевірці
            if user.email_confirmed and user.id_verification_status == 'pending' and user.id_verification_image:
                login_user(user, remember=True)
                flash('Ваші документи перевіряються адміністратором. Ми повідомимо вас про результат.', 'info')
                return redirect(url_for('views.verification_status'))
            
            # 4) якщо документи відхилені
            if user.email_confirmed and user.id_verification_status == 'rejected':
                login_user(user, remember=True)
                flash('Ваші документи були відхилені. Будь ласка, завантажте нове фото.', 'warning')
                return redirect(url_for('auth.upload_document'))
            
            login_user(user, remember=True)
            flash('Logging is successfully', 'success')
            if user.is_admin:
                return redirect(url_for('views.admin_home'))
            return redirect(url_for('views.home'))

        flash('Incorrect password or email, try again', 'error')
    return render_template("login.html", user=current_user, form=form)



@auth.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('views.index')) 


@auth.route('/verify-email/<token>')
def verify_email(token):
    email = confirm_verification_token(token, current_app.config['SECRET_KEY'])
    
    if not email:
        flash('Посилання для верифікації недійсне або застаріле.', category='error')
        return redirect(url_for('views.index'))
    
    user = User.query.filter_by(email=email).first()
    
    if not user:
        flash('Користувача не знайдено.', category='error')
        return redirect(url_for('views.index'))
    
    user.email_confirmed = True
    db.session.commit()

    login_user(user, remember=True)
    flash('Ваш email успішно підтверджено! Тепер потрібно завантажити фото вашого ID документа.', category='success')
    return redirect(url_for('auth.upload_document'))


@limiter.limit("20 per hour")
@auth.route('/upload-document', methods=['GET', 'POST'])
@login_required
def upload_document():
    if current_user.id_verification_status == 'approved':
        flash('Ваші документи вже верифіковані.', 'info')
        return redirect(url_for('views.home'))
    
    form = DocumentUploadForm()
    
    if form.validate_on_submit():
        file = form.id_document.data
        filename = secure_filename(f"id_{current_user.id}_{datetime.now().strftime('%Y%m%d%H%M%S')}.{file.filename.split('.')[-1]}")

        uploads_dir = os.path.join(current_app.root_path, 'static/uploads/documents')
        if not os.path.exists(uploads_dir):
            os.makedirs(uploads_dir)
        
        file_path = os.path.join(uploads_dir, filename)
        file.save(file_path)

        relative_path = f'uploads/documents/{filename}'
        current_user.id_verification_image = relative_path
        current_user.id_verification_status = 'pending'
        current_user.id_verification_date = datetime.now()
        db.session.commit()
        
        flash('Ваш документ успішно завантажено і буде перевірено адміністратором.', 'success')
        
        return redirect(url_for('views.verification_status'))
    
    return render_template('upload_document.html', form=form)

@limiter.limit("20 per hour")
@auth.route('/resend-verification')
@login_required
def resend_verification():
    if current_user.email_confirmed:
        flash('Ваш email вже підтверджено.', 'info')
        return redirect(url_for('views.home'))

    token = generate_verification_token(current_user.email, current_app.config['SECRET_KEY'])
    if send_verification_email(current_user.email, token, current_app):
        flash('Новий лист для верифікації надіслано. Будь ласка, перевірте вашу пошту.', 'success')
    else:
        flash('Виникла помилка при відправці email. Спробуйте ще раз пізніше.', 'error')

    return render_template('verify_reminder.html')


@auth.route('/help')
def help():
    return render_template('help.html')