from flask import url_for, render_template
from itsdangerous import URLSafeTimedSerializer
import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def generate_verification_token(email, secret_key):
    """Генерує токен для верифікації email"""
    serializer = URLSafeTimedSerializer(secret_key)
    return serializer.dumps(email, salt='email-verification')

def confirm_verification_token(token, secret_key, expiration=3600):
    """Підтверджує токен верифікації email"""
    serializer = URLSafeTimedSerializer(secret_key)
    try:
        email = serializer.loads(
            token,
            salt='email-verification',
            max_age=expiration
        )
        return email
    except:
        return None

def send_verification_email(to_email, token, app):
    """Відправляє email для верифікації"""
    sender_email = os.getenv("MAIL_USERNAME")
    sender_password = os.getenv("MAIL_PASSWORD")
    
    # Створюємо URL для верифікації
    verify_url = url_for('auth.verify_email', token=token, _external=True)
    
    # Створюємо HTML повідомлення
    msg = MIMEMultipart('alternative')
    msg['Subject'] = "Підтвердження email для системи голосування"
    msg['From'] = sender_email
    msg['To'] = to_email
    
    # Текстова версія листа
    text = f"""
    Вітаємо!
    
    Будь ласка, перейдіть за посиланням нижче для підтвердження вашої адреси електронної пошти:
    {verify_url}
    
    Якщо ви не реєструвалися в нашій системі, проігноруйте цей лист.
    """
    
    # HTML версія листа
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Підтвердження Email</title>
    </head>
    <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
        <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
            <h2 style="color: #3060A8;">Підтвердження Email</h2>
            <p>Вітаємо!</p>
            <p>Дякуємо за реєстрацію в нашій системі онлайн-голосування.</p>
            <p>Для підтвердження вашої адреси електронної пошти, будь ласка, натисніть на кнопку нижче:</p>
            <p style="text-align: center;">
                <a href="{verify_url}" style="background-color: #3060A8; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; display: inline-block;">Підтвердити Email</a>
            </p>
            <p>Або перейдіть за посиланням: <a href="{verify_url}">{verify_url}</a></p>
            <p>Якщо ви не реєструвалися в нашій системі, просто проігноруйте цей лист.</p>
            <p>З повагою,<br>Команда системи таємного голосування</p>
        </div>
    </body>
    </html>
    """
    
    # Додаємо текстову і HTML версії до повідомлення
    msg.attach(MIMEText(text, 'plain'))
    msg.attach(MIMEText(html, 'html'))
    
    try:
        # Налаштовуємо з'єднання з SMTP сервером
        if "mailtrap" in sender_email:
            # Для Mailtrap
            server = smtplib.SMTP('smtp.mailtrap.io', 2525)
        else:
            # Для Gmail або інших постачальників
            server = smtplib.SMTP('smtp.gmail.com', 587)
            server.starttls()
        
        server.login(sender_email, sender_password)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        print(f"Error sending email: {e}")
        return False
    

def send_verification_status_email(to_email, status, notes=None, app=None):
    """Відправляє email з результатом верифікації документів"""
    sender_email = os.getenv("MAIL_USERNAME")
    sender_password = os.getenv("MAIL_PASSWORD")
    
    # Створюємо HTML повідомлення
    msg = MIMEMultipart('alternative')
    
    if status == 'approved':
        msg['Subject'] = "Ваші документи підтверджено!"
        
        # Текстова версія листа
        text = """
        Вітаємо!
        
        Ваш документ для верифікації було успішно підтверджено.
        Тепер ви можете повністю користуватися системою онлайн-голосування.
        
        З повагою,
        Команда системи таємного голосування
        """
        
        # HTML версія листа
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Документи підтверджено</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
                <h2 style="color: #28a745;">Документи підтверджено!</h2>
                <p>Вітаємо!</p>
                <p>Ваш документ для верифікації було успішно підтверджено.</p>
                <p>Тепер ви можете повністю користуватися системою онлайн-голосування.</p>
                <p>З повагою,<br>Команда системи таємного голосування</p>
            </div>
        </body>
        </html>
        """
    else:  # rejected
        msg['Subject'] = "Необхідна повторна верифікація документів"
        
        notes_text = f"\nПримітка адміністратора: {notes}" if notes else ""
        
        # Текстова версія листа
        text = f"""
        Вітаємо!
        
        На жаль, ваш документ для верифікації було відхилено.{notes_text}
        
        Будь ласка, увійдіть у систему і завантажте новий документ для верифікації.
        
        З повагою,
        Команда системи таємного голосування
        """
        
        # HTML версія листа
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Необхідна повторна верифікація</title>
        </head>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
                <h2 style="color: #dc3545;">Необхідна повторна верифікація</h2>
                <p>Вітаємо!</p>
                <p>На жаль, ваш документ для верифікації було відхилено.</p>
                {f'<p><strong>Примітка адміністратора:</strong> {notes}</p>' if notes else ''}
                <p>Будь ласка, увійдіть у систему і завантажте новий документ для верифікації.</p>
                <p>Якщо ви ввжаєте що допустилися помилки під час введення даних - повідомте нас про це</p>
                <p>З повагою,<br>Команда системи таємного голосування</p>
            </div>
        </body>
        </html>
        """
    
    msg['From'] = sender_email
    msg['To'] = to_email
    
    # Додаємо текстову і HTML версії до повідомлення
    msg.attach(MIMEText(text, 'plain'))
    msg.attach(MIMEText(html, 'html'))
    
    try:
        # Налаштовуємо з'єднання з SMTP сервером
        if "mailtrap" in sender_email:
            # Для Mailtrap
            server = smtplib.SMTP('smtp.mailtrap.io', 2525)
        else:
            # Для Gmail або інших постачальників
            server = smtplib.SMTP('smtp.gmail.com', 587)
            server.starttls()
        
        server.login(sender_email, sender_password)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        print(f"Error sending email: {e}")
        return False
    

def send_voting_notification_email(to_email, voting, app):
    """
    Відправляє виборцю листа з повідомленням, що голосування
    з назвою voting.title щойно розпочалося.
    """
    sender_email = os.getenv("MAIL_USERNAME")
    sender_password = os.getenv("MAIL_PASSWORD")

    msg = MIMEMultipart('alternative')
    msg['Subject'] = f"Голосування «{voting.title}» розпочато"
    msg['From'] = sender_email
    msg['To'] = to_email

    text = f"""
    Вітаємо! 
    Вас додано до голосування: “{voting.title}” яке щойно запустив адміністратор.
    Щоб переглянути голосування та в подальшому віддати свій голос, будь ласка, 
    увійдіть у свій акаунт та перейдіть на вкладку "Голосування".
    """
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Вас додано до голосування</title>
    </head>
    <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
        <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
            <h1 style="color: #28a745; font-size: 24px; font-weight: bold; text-align: left;">Вас додано до голосування</h1>
            <p style="font-weight: bold; font-size: 16px; text-align: left;">Вас додано до голосування: «{voting.title}» яке щойно запустив адміністратор!</p>
            <p style="text-align: left;">Щоб переглянути голосування та в подальшому віддати свій голос, будь ласка,</p>
            <p style="text-align: left;">увійдіть у свій акаунт та перейдіть на вкладку "Голосування"</p>
            <p style="text-align: left;">З повагою,<br>Команда системи таємного голосування</p>
        </div>
    </body>
    </html>
    """

    msg.attach(MIMEText(text, 'plain'))
    msg.attach(MIMEText(html, 'html'))

    try:
        server = smtplib.SMTP('smtp.gmail.com', 587)
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(msg)
        server.quit()
        return True
    except Exception as e:
        app.logger.error(f"Не вдалося відправити сповіщення про голосування {voting.id} на {to_email}: {e}")
        return False
