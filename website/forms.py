from flask_wtf import FlaskForm, RecaptchaField
from flask_wtf.file import FileField, FileRequired, FileAllowed
from .models import User
from wtforms import StringField, PasswordField, SubmitField, TextAreaField, DateTimeLocalField, FieldList, FormField, SubmitField, SelectField
from wtforms.fields import EmailField
from wtforms.validators import (
    DataRequired, Email, Length, Regexp, EqualTo, ValidationError
)


class LoginForm(FlaskForm):
    email = EmailField(
        'Електронна адреса',
        validators=[
            DataRequired(message="Електронна адреса є обов'язковою"),
            Email(message="Введіть коректну електронну адресу")
        ],
        render_kw={"autocomplete": "email", "autofocus": True}
    )
    
    password = PasswordField(
        'Пароль',
        validators=[
            DataRequired(message="Пароль є обов'язковим"),
            Length(min=12, max=128, message="Пароль має бути від 12 до 128 символів")
        ],
        render_kw={"autocomplete": "current-password"}
    )

    submit = SubmitField('Увійти')

class RegistrationForm(FlaskForm):
    email = EmailField(
        'Email',
        validators=[
            DataRequired(message="Email є обов'язковим для вводу"),
            Email(message="Введіть валідну електронну адресу")
        ],
        render_kw={"autocomplete": "email"}
    )

    id_card_number = StringField(
        'Номер ID-картки',
        validators=[
            DataRequired(message="Номер ID-картки є обов'язковим."),
            Regexp(r'^\d{9}$', message="Номер ID-картки має містити рівно 9 цифр.")
        ],
        render_kw={"maxlength": 9}
    )

    password = PasswordField(
        'Пароль',
        validators=[
            DataRequired(message="Пароль є обов'язковим для вводу"),
            Length(min=12, max=20, message="Довжина пароля: від 12 до 20 символів"),
            Regexp(r'.*[a-z].*', message="Пароль має містити щонайменше одну малу літеру"),
            Regexp(r'.*[A-Z].*', message="Пароль має містити щонайменше одну велику літеру"),
            Regexp(r'.*\d.*',   message="Пароль має містити щонайменше одну цифру"),
            Regexp(r'.*[@$!%*?&].*', message="Пароль має містити щонайменше один спеціальний символ @$!%*?&")
        ],
        render_kw={"autocomplete": "new-password"}
    )

    confirm_password = PasswordField(
        'Підтвердіть пароль',
        validators=[
            DataRequired(message="Підтвердіть пароль"),
            EqualTo('password', message="Паролі повинні співпадати")
        ],
        render_kw={"autocomplete": "new-password"}
    )

    recaptcha = RecaptchaField()

    submit = SubmitField('Зареєструватися')

    # Перевірка унікальності email
    def validate_email(self, field):
        if User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError("Користувач з таким email вже існує.")

    # Перевірка унікальності номера ID-картки
    def validate_id_card_number(self, field):
        if User.query.filter_by(id_card_number=field.data).first():
            raise ValidationError("Користувач з такою ID-карткою вже зареєстрований.")


class CandidateForm(FlaskForm):
    name = StringField("Ім'я кандидата", validators=[DataRequired()])
    party = StringField("Партія", validators=[DataRequired()])

class CreateVotingForm(FlaskForm):
    title = StringField("Назва голосування", validators=[DataRequired()])
    description = TextAreaField("Опис", validators=[DataRequired()])
    start_time = DateTimeLocalField("Час початку", format="%Y-%m-%dT%H:%M", validators=[DataRequired()])
    end_time = DateTimeLocalField("Час завершення", format="%Y-%m-%dT%H:%M", validators=[DataRequired()])
    candidates = FieldList(FormField(CandidateForm))  
    submit = SubmitField("Створити голосування")

class VoteForm(FlaskForm):
    selected_candidate = SelectField("Виберіть одного із кандидаітв зі списку нижче:", choices=[('', 'Вибрати кандидата')],  validators=[DataRequired()])
    submit = SubmitField("Проголосувати")


class DocumentUploadForm(FlaskForm):
    id_document = FileField('Фото ID картки/паспорта', validators=[
        FileRequired(), 
        FileAllowed(['jpg', 'png', 'jpeg'], 'Дозволені лише зображення!')
    ])
    submit = SubmitField('Завантажити')