from flask_login import UserMixin
from website import db
from datetime import datetime, timezone


voting_users = db.Table(
    'voting_users',
    db.Column('user_id', db.Integer, db.ForeignKey('user.id'), primary_key=True),
    db.Column('voting_id', db.Integer, db.ForeignKey('voting.id'), primary_key=True)
)

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True)
    id_card_number = db.Column(db.String(64), unique=True, nullable=False)
    password = db.Column(db.String(150))
    created_on = db.Column(db.DateTime, nullable=False, default=datetime.now(timezone.utc))
    is_admin = db.Column(db.Boolean, nullable=False, default=False)
    email_confirmed = db.Column(db.Boolean, nullable=False, default=False)
    id_verification_status = db.Column(db.String(20), default='pending')  # pending, approved, rejected
    id_verification_image = db.Column(db.String(255), nullable=True)  # шлях до фото
    id_verification_date = db.Column(db.DateTime, nullable=True)  # дата верифікації
    id_verification_notes = db.Column(db.Text, nullable=True) 
    votings = db.relationship('Voting', secondary=voting_users, back_populates='voters')

    def __repr__(self):
        return f"<User {self.id}, Email: {self.email}>"
    

class Voting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    start_time = db.Column(db.DateTime, nullable=False)
    end_time = db.Column(db.DateTime, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)  
    is_started = db.Column(db.Boolean, nullable=False, default=False)  
    
    candidates = db.relationship('Candidate', backref='voting', cascade="all, delete-orphan")
    voters = db.relationship('User', secondary=voting_users, back_populates='votings')

    def __repr__(self):
        return f"<Voting {self.title}, Created by {self.created_by}>"


class Candidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    party = db.Column(db.String(200), nullable=True)
    voting_id = db.Column(db.Integer, db.ForeignKey('voting.id'), nullable=False)

    def __repr__(self):
        return f"<Candidate {self.name}, Party: {self.party}>"