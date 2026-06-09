from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from .models import db, Voting, Candidate, User
from .forms import CreateVotingForm, VoteForm
from .email_utils import send_verification_status_email, send_voting_notification_email
from datetime import datetime, timezone
from flask import jsonify, send_from_directory
from flask import current_app
from .auth import hash_id_card
import requests
import os
import hashlib
import threading

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ROOT_CA = os.path.join(PROJECT_ROOT, 'certs', 'ca', 'rootCA.crt')

# ── Кеш SHA-256 хешу клієнтського файлу ──────────────────────────────────────
# Обчислюється один раз при першому запиті (lazy), зберігається до перезапуску.
# _client_hash_lock захищає від race condition при конкурентних запитах.
_client_hash_cache: str | None = None
_client_hash_lock = threading.Lock()


def _compute_client_sha256() -> str | None:
    """
    Обчислює SHA-256 хеш файлу VotingClient.exe.
    Повертає hex-рядок або None, якщо файл не знайдено.
    Потокобезпечне ледаче кешування: файл читається один раз, результат
    зберігається у _client_hash_cache на весь час роботи сервера.
    """
    global _client_hash_cache
    if _client_hash_cache is not None:
        return _client_hash_cache

    with _client_hash_lock:
        # Повторна перевірка після отримання блокування (double-checked locking)
        if _client_hash_cache is not None:
            return _client_hash_cache

        client_dir = os.path.join(os.path.dirname(__file__), 'static', 'client')
        client_path = os.path.join(client_dir, 'VotingClient.exe')

        if not os.path.isfile(client_path):
            return None

        sha256 = hashlib.sha256()
        try:
            with open(client_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha256.update(chunk)
            _client_hash_cache = sha256.hexdigest()
        except OSError:
            return None

    return _client_hash_cache


views = Blueprint('views', __name__)


from functools import wraps


def verified_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login', next=request.endpoint))
        if not current_user.email_confirmed:
            flash('Будь ласка, підтвердіть вашу електронну пошту для доступу.', 'warning')
            return redirect(url_for('auth.resend_verification'))
        if current_user.id_verification_status == 'pending' and not current_user.id_verification_image:
            flash('Завантажте фото вашого ID документа для верифікації.', 'info')
            return redirect(url_for('auth.upload_document'))
        if current_user.id_verification_status == 'pending' and current_user.id_verification_image:
            flash('Ваші документи перевіряються адміністратором.', 'info')
            return redirect(url_for('views.verification_status'))
        if current_user.id_verification_status == 'rejected':
            flash('Ваші документи було відхилено. Завантажте нові.', 'warning')
            return redirect(url_for('auth.upload_document'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login', next=request.endpoint))
        if not current_user.is_admin:
            flash('Доступ заборонено. Потрібні права адміністратора.', 'danger')
            return redirect(url_for('views.index'))
        return f(*args, **kwargs)
    return decorated


# ── Завантаження десктопного клієнта ─────────────────────────────────────────

@views.route('/download_client')
@verified_required
def download_client():
    """
    Віддає файл VotingClient.exe для завантаження.
    Доступний лише верифікованим користувачам.
    send_from_directory з as_attachment=True встановлює
    Content-Disposition: attachment, що запобігає виконанню у браузері.
    """
    client_dir = os.path.join(current_app.root_path, 'static', 'client')
    return send_from_directory(
        directory=client_dir,
        path='VotingClient.exe',
        as_attachment=True,
        mimetype='application/octet-stream',
    )


@views.route('/download_client_page')
@verified_required
def download_client_page():
    """
    Рендерить сторінку із інструкцією та кнопкою завантаження клієнта.
    Передає SHA-256 хеш файлу у шаблон для верифікації цілісності.
    """
    exe_sha256 = _compute_client_sha256()
    return render_template('download_client.html', exe_sha256=exe_sha256)


# ── Основні маршрути ──────────────────────────────────────────────────────────

@views.route('/')
def index():
    return render_template("index.html", user=current_user)


@views.route('/home')
@verified_required
def home():
    return render_template("home.html", user=current_user)


@views.route('/admin_home')
@admin_required
def admin_home():
    return render_template("admin_home.html", user=current_user)

@views.route('/verification-status')
@login_required
def verification_status():
    if current_user.id_verification_status == 'approved':
        return redirect(url_for('views.home'))
    
    return render_template("verification_status.html", user=current_user)


@views.route('/verify-documents', methods=['GET', 'POST'])
@admin_required
def verify_documents():
    check_result = None
    checked_user = None
    raw_input = None
    
    # Перевірка хешу ID-карти
    if request.method == 'POST' and 'raw_id' in request.form and 'user_id' in request.form:
        raw_input = request.form['raw_id'].strip()
        try:
            uid = int(request.form['user_id'])
            checked_user = User.query.get(uid)
            
            if not checked_user:
                flash('Користувача з таким ID не знайдено', 'warning')
            elif not raw_input:
                flash('Номер документа не може бути порожнім', 'warning')
            else:
                # Генеруємо хеш так само, як при реєстрації
                from .auth import hash_id_card  # Використовуємо існуючу функцію з auth.py
                hashed = hash_id_card(raw_input)
                check_result = (hashed == checked_user.id_card_number)
        except (ValueError, TypeError):
            flash('Некоректний ID користувача', 'danger')
    
    # Отримуємо всіх користувачів з статусом верифікації 'pending'
    pending_users = User.query.\
        filter_by(id_verification_status='pending').\
        filter(User.id_verification_image.isnot(None)).\
        all()

    return render_template(
        "verify_documents.html",
        pending_users=pending_users,
        check_result=check_result,
        checked_user=checked_user,
        raw_input=raw_input,
        user=current_user
    )

@views.route('/process-verification/<int:user_id>', methods=['POST'])
@admin_required
def process_verification(user_id):
    user_to_verify = User.query.get_or_404(user_id)
    status = request.form.get('status')
    notes = request.form.get('notes', '')
    
    if status not in ['approved', 'rejected']:
        flash('Невірний статус верифікації', 'danger')
        return redirect(url_for('views.verify_documents'))
    
    user_to_verify.id_verification_status = status
    user_to_verify.id_verification_notes = notes
    user_to_verify.id_verification_date = datetime.now(timezone.utc)
    
    send_verification_status_email(user_to_verify.email, status, notes, current_app)
    
    # Видаляємо фото після прийняття рішення
    if user_to_verify.id_verification_image:
        try:
            file_path = os.path.join(current_app.root_path, 'static', user_to_verify.id_verification_image)
            if os.path.exists(file_path):
                os.remove(file_path)
            user_to_verify.id_verification_image = None
        except Exception as e:
            flash(f'Помилка при видаленні фото: {str(e)}', 'warning')
    
    db.session.commit()
    
    flash(f'Верифікація користувача {user_to_verify.email} оновлена до статусу "{status}"', 'success')
    return redirect(url_for('views.verify_documents'))


@views.route('/create_vote',  methods=['GET', 'POST'])
@admin_required
def create_vote():
    form = CreateVotingForm()
    if form.validate_on_submit():

        if len(form.candidates.data) < 2:
            flash("Голосування повинно містити щонайменше 2 кандидатів.", "danger")
            return render_template("create_vote.html", form=form, user=current_user)
        
        new_voting = Voting(
            title=form.title.data,
            description=form.description.data,
            start_time=form.start_time.data,
            end_time=form.end_time.data,
            created_by=current_user.id,
            is_started=False
        )
            
        db.session.add(new_voting)
        db.session.commit()
        
        for candidate_data in form.candidates.data:
            new_candidate = Candidate(
                name=candidate_data["name"],
                party=candidate_data["party"],
                voting_id=new_voting.id 
            )
            db.session.add(new_candidate)
        
        db.session.commit()

        # Реєстрація голосування на сервері реєстратора
        try:
            response = requests.post('https://localhost:5001/register_voting', 
                json={'voting_id': new_voting.id},
                verify=ROOT_CA  
            )
            if response.status_code not in (200, 201):
                flash(f"Помилка реєстрації голосування: {response.json().get('error', 'Невідома помилка')}", "warning")
        except Exception as e:
            flash(f"Не вдалося зареєструвати голосування в реєстраторі: {str(e)}", "warning")

        flash("Голосування успішно створене!", "success")
        return redirect(url_for('views.admin_home'))
    
    return render_template("create_vote.html",form=form, user=current_user)




@views.route('/add_voters', methods=['GET'])
@admin_required
def add_voters_page():
    votings = Voting.query\
        .with_entities(Voting.id, Voting.title)\
        .filter(
            Voting.start_time > datetime.now(timezone.utc),
            Voting.is_started == False,
            Voting.end_time > datetime.now(timezone.utc)
        )\
        .all()
    return render_template('add_voters.html', votings=votings, user=current_user)



@views.route('/add_voters', methods=['POST'])
@admin_required
def add_voters():
    data = request.get_json() or {}
    voting_id = data.get('voting_id')
    user_ids = data.get('voters', [])

    voting = Voting.query.get(voting_id)
    if not voting:
        return jsonify({'error': 'Голосування не знайдено'}), 404

    existing_ids = { u.id for u in voting.voters }

    added = 0
    for uid in user_ids:
        voter = User.query.get(uid)
        if voter and uid not in existing_ids:
            voting.voters.append(voter)
            added += 1

    if added > 0:
        db.session.commit()
        return jsonify({'message': f'{added} виборців успішно додано'}), 200
    else:
        return jsonify({'error': 'Жодного нового виборця не додано'}), 400
    
@views.route('/search_voter', methods=['POST'])
@admin_required
def search_voter():
    data = request.get_json()
    if not data or 'id_card_number' not in data:
        return jsonify({'error': 'Некоректний запит'}), 400
    
    raw_id = data['id_card_number'].strip()
    hashed_id = hash_id_card(raw_id)

    voter = User.query.filter_by(id_card_number=hashed_id).first()

    if voter:
        if voter.is_admin:
            return jsonify({'error': 'Адміністратори не можуть бути виборцями.'}), 400
        else:
            return jsonify({'id': voter.id,'email': voter.email,'id_card_number': voter.id_card_number})
    else:
        return jsonify({'error': 'Виборець не знайдений'}), 404

@views.route('/start_voting', methods=['GET'])
@verified_required
def start_voting():

    current_time = datetime.now(timezone.utc)
    votings = Voting.query.filter(
        Voting.is_started == False,
        Voting.start_time > current_time
    ).all()

    return render_template("start_voting.html", votings=votings, user=current_user)


@views.route('/api/start_voting', methods=['POST'])
@admin_required
def api_start_voting():

    data = request.get_json()

    if not data or 'voting_id' not in data:
        return jsonify({'error': 'Некоректний запит'}), 400

    voting_id = data.get('voting_id')
    voting = Voting.query.get(voting_id)

    if not voting:
        return jsonify({'error': 'Голосування не знайдено'}), 404

    if voting.is_started:
        return jsonify({'error': 'Голосування вже розпочато'}), 400
    
    if len(voting.candidates) < 2:
        return jsonify({'message': 'Голосування має містити щонайменше 2 кандидатів.'}), 400
    if len(voting.voters) < 2:
        return jsonify({'message': 'Голосування має містити щонайменше 2 виборців.'}), 400

    voting.is_started = True
    db.session.commit()

    failures = []
    for voter in voting.voters:
        ok = send_voting_notification_email(voter.email, voting, current_app)
        if not ok:
            failures.append(voter.email)

    if failures:
        return jsonify({
            'message': 'Голосування запущено, але не вдалося сповістити деяких виборців.',
            'failed_emails': failures
        }), 207

    return jsonify({'message': 'Голосування успішно запущено'}), 200


@views.route('/get_voting_details/<int:voting_id>', methods=['GET'])
@admin_required
def get_voting_details(voting_id):
    
    voting = Voting.query.get(voting_id)
    
    if not voting:
        return jsonify({'error': 'Голосування не знайдено'}), 404
    
    voting_data = {
        'id': voting.id,
        'title': voting.title,
        'description': voting.description,
        'start_time': voting.start_time.isoformat(),
        'end_time': voting.end_time.isoformat(),

        'candidates': [
            {
                'id': candidate.id,
                'name': candidate.name,
                'party': candidate.party
            } for candidate in voting.candidates
        ],

        'voters': [
            {
                'id': voter.id,
                'email': voter.email,
                'id_card_number': voter.id_card_number
            } for voter in voting.voters
        ]
    }
    
    return jsonify(voting_data)



@views.route('/my-votings', methods=['GET'])
@verified_required
def my_votings():
    all_votings = current_user.votings

    started_votings = sorted(
        [v for v in all_votings if v.is_started],
        key=lambda v: v.end_time,
        reverse=True
    )

    current_time = datetime.now()

    
    return render_template("votings_user.html", 
                          votings=started_votings, 
                          current_time=current_time)


@views.route('/vote/<int:voting_id>', methods=['GET', 'POST'])
@verified_required
def vote(voting_id):
    voting = Voting.query.get_or_404(voting_id)
    current_time = datetime.now()
 
    if current_user not in voting.voters:
        flash("Ви не маєте доступу до цього голосування", "danger")
        return redirect(url_for('views.my_votings'))

    if current_time < voting.start_time:
        flash("Голосування ще не розпочалось", "warning")
        return redirect(url_for('views.my_votings'))
    
    if current_time > voting.end_time:
        flash("Голосування вже завершено", "warning")
        return redirect(url_for('views.my_votings'))

    remaining_time = voting.end_time - current_time
    days, seconds = remaining_time.days, remaining_time.seconds
    hours = seconds // 3600
    minutes = (seconds % 3600) // 60
    
    time_left = {
        'days': days,
        'hours': hours,
        'minutes': minutes
    }

    form = VoteForm()
    form.selected_candidate.choices = [('', 'Вибрати кандидата')] + [(c.id, c.name) for c in voting.candidates]


    if form.validate_on_submit():
        selected_candidate_id = form.selected_candidate.data
    
        
        if not selected_candidate_id:
            flash("Будь ласка, виберіть кандидата", "danger")
        else:
            flash("Ваш голос успішно зараховано!", "success")
            return redirect(url_for('views.my_votings'))
    
    return render_template("vote.html", 
                          voting=voting, 
                          candidates=voting.candidates,
                          time_left=time_left,
                          user=current_user,
                          form=form)



def get_voting_info(voting_id):
    """Допоміжна функція для отримання інформації про голосування"""
    voting = Voting.query.get(voting_id)
    if not voting:
        return {}
    
    return {
        'id': voting.id,
        'title': voting.title,
        'description': voting.description,
        'start_time': voting.start_time.isoformat() if voting.start_time else None,
        'end_time': voting.end_time.isoformat() if voting.end_time else None,
        'created_by': voting.created_by,
        'is_started': voting.is_started,
        'total_voters': len(voting.voters)
    }

def get_candidates_info(voting_id):
    """Допоміжна функція для отримання кандидатів"""
    candidates = Candidate.query.filter_by(voting_id=voting_id).all()
    return [
        {
            'id': candidate.id,
            'name': candidate.name,
            'party': candidate.party
        }
        for candidate in candidates
    ]

def get_voters_info(voting_id):
    """Допоміжна функція для отримання виборців"""
    voting = Voting.query.get(voting_id)
    if not voting:
        return []
    
    return [
        {
            'id': voter.id,
            'email': voter.email,
            'id_card_number': voter.id_card_number
        }
        for voter in voting.voters
    ]

def format_results_with_candidates(results, candidates_info):
    """Форматує результати голосування з детальною інформацією про кандидатів"""
    formatted_results = []
    total_votes = sum(results.values())
    
    # Створюємо словник для швидкого пошуку інформації про кандидатів за ID
    candidates_dict = {str(c['id']): c for c in candidates_info}
    
    for candidate_id, votes in results.items():
        candidate = candidates_dict.get(candidate_id, {'name': f'Невідомий кандидат ({candidate_id})', 'party': 'Невідомо'})
        percentage = round((votes / total_votes * 100), 2) if total_votes > 0 else 0
        
        formatted_results.append({
            'candidate_id': candidate_id,
            'candidate_name': candidate['name'],
            'party': candidate['party'],
            'votes': votes,
            'percentage': percentage
        })
    
    formatted_results.sort(key=lambda x: x['votes'], reverse=True)
    
    return formatted_results

def calculate_turnout(votes_cast, total_voters):
    """Обчислює явку виборців у відсотках"""
    if total_voters <= 0:
        return 0
    return round((votes_cast / total_voters * 100), 2)


@views.route('/count_votes')
@admin_required
def count_votes():
    current_time = datetime.now()
    
    completed_votings = Voting.query.filter(
        Voting.is_started == True,
        Voting.end_time < current_time
    ).order_by(Voting.end_time.desc()).all()
    
    return render_template("count_votes.html", completed_votings=completed_votings, user=current_user)


@views.route('/get_voting_results/<int:voting_id>', methods=['GET'])
@admin_required
def get_voting_results(voting_id):
    if not current_user.is_admin:
        return jsonify({'error': 'Доступ заборонено'}), 403
    
    voting_info = get_voting_info(voting_id)
    candidates_info = get_candidates_info(voting_id)
    
    try:
        response = requests.get(
            f'https://localhost:5002/get_results/{voting_id}',
            verify=ROOT_CA
        )
        if not response.ok:
            return jsonify({'error': f'Помилка отримання результатів: {response.status_code}'}), response.status_code
        
        agency_data = response.json()
        results = agency_data.get('results', {})
    except Exception as e:
        return jsonify({'error': f'Помилка зєднання з виборчим агентством: {str(e)}'}), 500
    
    formatted_results = format_results_with_candidates(results, candidates_info)
    votes_cast = sum(results.values())
    total_voters = voting_info.get('total_voters', 0)
    turnout = calculate_turnout(votes_cast, total_voters)
    return jsonify({
        'voting_id': voting_id,
        'title': voting_info.get('title', ''),
        'description': voting_info.get('description', ''),
        'end_time': voting_info.get('end_time', ''),
        'total_voters': total_voters,
        'votes_cast': votes_cast,
        'turnout': turnout,
        'results': formatted_results,
        'calculated_at': agency_data.get('calculated_at', ''),
        # Докази правильного дешифрування (Chaum-Pedersen).
        # Ключі — рядкові ID кандидатів, що збігаються з candidate_id у results.
        # Значення — dict {aggregated_C1, aggregated_C2, M_point, proof: {c, s}}
        # або null якщо для цього кандидата доказ не вдалося згенерувати.
        'decryption_proofs': agency_data.get('decryption_proofs', {}),
    })


@views.route('/voting_history_user', methods=['GET'])
@verified_required
def voting_history_user():
    """Сторінка історії голосувань для звичайного користувача"""
    # Отримуємо голосування, до яких користувач був запрошений
    user_votings = current_user.votings
    
    # Фільтруємо завершені голосування
    current_time = datetime.now()
    completed_votings = sorted(
        [v for v in user_votings if v.is_started and v.end_time < current_time],
        key=lambda v: v.end_time,
        reverse=True
    )
    
    return render_template("voting_history_user.html", 
                          completed_votings=completed_votings, 
                          user=current_user)


@views.route('/get_user_voting_results/<int:voting_id>', methods=['GET'])
@verified_required
def get_user_voting_results(voting_id):
    """Отримує та форматує результати голосування для звичайного користувача"""
    # Перевірка, чи користувач має доступ до цього голосування
    voting = Voting.query.get_or_404(voting_id)
    
    if current_user not in voting.voters:
        return jsonify({'error': 'Ви не маєте доступу до цього голосування'}), 403
    
    # Перевірка, чи голосування завершено
    current_time = datetime.now()
    if current_time < voting.end_time:
        return jsonify({'error': 'Голосування ще не завершено'}), 400
    
    # Отримання інформації про голосування і кандидатів
    voting_info = get_voting_info(voting_id)
    candidates_info = get_candidates_info(voting_id)
    
    # Запит результатів з API виборчого агентства
    try:
        response = requests.get(
            f'https://localhost:5002/get_results/{voting_id}',
            verify=ROOT_CA
        )
        if not response.ok:
            return jsonify({'error': f'Помилка отримання результатів: {response.status_code}'}), response.status_code
        
        agency_data = response.json()
        results = agency_data.get('results', {})
    except Exception as e:
        return jsonify({'error': f'Помилка зєднання з виборчим агентством: {str(e)}'}), 500
    
    # Форматування результатів для відображення у веб-інтерфейсі
    formatted_results = format_results_with_candidates(results, candidates_info)
    votes_cast = sum(results.values())
    total_voters = voting_info.get('total_voters', 0)
    turnout = calculate_turnout(votes_cast, total_voters)
    
    # Визначення валідності результатів голосування
    is_valid = True
    validity_message = ""
    
    # Перевірка явки
    if turnout < 50:
        is_valid = False
        validity_message = "Результати голосування недійсні через низьку явку (менше 50%)."
    
    # Перевірка рівності голосів (при наявності принаймні двох кандидатів)
    if len(formatted_results) >= 2:
        top_candidates = formatted_results[:2]
        if top_candidates[0]['votes'] == top_candidates[1]['votes']:
            is_valid = False
            validity_message = "Результати голосування недійсні через рівність голосів між лідерами."
    
    return jsonify({
        'voting_id': voting_id,
        'title': voting_info.get('title', ''),
        'description': voting_info.get('description', ''),
        'end_time': voting_info.get('end_time', ''),
        'total_voters': total_voters,
        'votes_cast': votes_cast,
        'turnout': turnout,
        'results': formatted_results,
        'is_valid': is_valid,
        'validity_message': validity_message,
        'calculated_at': agency_data.get('calculated_at', ''),
        # Докази правильного дешифрування (Chaum-Pedersen).
        # Ключі — рядкові ID кандидатів, що збігаються з candidate_id у results.
        'decryption_proofs': agency_data.get('decryption_proofs', {}),
    })


@views.route('/active_votings')
@admin_required
def active_votings():
    """Відображає активні голосування, створені поточним адміністратором"""
    current_time = datetime.now()
    
    active_votings = Voting.query.filter(
        Voting.created_by == current_user.id,
        Voting.start_time <= current_time,
        Voting.is_started == True,
        Voting.end_time > current_time
    ).order_by(Voting.start_time.desc()).all()
    
    return render_template("active_votings.html", active_votings=active_votings, user=current_user)