"""SQLAlchemy database models for PawAdopt Flask.

Covers every table from the original PawAdopt MySQL schema (`sql/*.sql`),
portable across both SQLite (local / PythonAnywhere Free) and MySQL/MariaDB.
"""

from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def utcnow() -> datetime:
    """Return a naive UTC datetime for clean SQLite & MySQL compatibility."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ─────────────────────────────────────────────────────────────────────────────
# Users & Profiles
# ─────────────────────────────────────────────────────────────────────────────

class User(db.Model):
    __tablename__ = "users"

    user_id = db.Column(db.Integer, primary_key=True)
    role = db.Column(db.String(20), nullable=False, default="ADOPTER", index=True)
    # Roles: ADOPTER, SHELTER, VETERINARY, ADMIN
    approval_status = db.Column(db.String(20), nullable=False, default="APPROVED")
    # Statuses: APPROVED, PENDING, REJECTED (SHELTER/VETERINARY start PENDING)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    email = db.Column(db.String(100), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    email_verified_at = db.Column(db.DateTime, nullable=True)
    privacy_accepted_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    adopter_profile = db.relationship(
        "AdopterProfile", backref="user", uselist=False, cascade="all, delete-orphan"
    )
    shelter_profile = db.relationship(
        "ShelterProfile", backref="user", uselist=False, cascade="all, delete-orphan"
    )
    preferences = db.relationship(
        "UserPreference", backref="user", uselist=False, cascade="all, delete-orphan"
    )
    pets = db.relationship(
        "Pet", backref="shelter_user", lazy="dynamic", cascade="all, delete-orphan"
    )
    notifications = db.relationship(
        "Notification", backref="user", lazy="dynamic", cascade="all, delete-orphan"
    )

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_shelter_role(self) -> bool:
        return self.role in ("SHELTER", "VETERINARY")

    @property
    def role_label(self) -> str:
        labels = {
            "ADOPTER": "Adopter",
            "SHELTER": "Shelter",
            "VETERINARY": "Shelter",
            "ADMIN": "Administrator",
        }
        return labels.get(self.role, self.role.title())

    @property
    def display_name(self) -> str:
        if self.role == "ADOPTER" and self.adopter_profile and self.adopter_profile.full_name:
            return self.adopter_profile.full_name
        if self.is_shelter_role and self.shelter_profile and self.shelter_profile.shelter_name:
            return self.shelter_profile.shelter_name
        return self.username

    @property
    def avatar_url(self) -> str | None:
        if self.role == "ADOPTER" and self.adopter_profile:
            return self.adopter_profile.avatar_url
        if self.is_shelter_role and self.shelter_profile:
            return self.shelter_profile.logo_url
        return None


class AdopterProfile(db.Model):
    __tablename__ = "adopter_profiles"

    adopter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), primary_key=True
    )
    full_name = db.Column(db.String(100), nullable=True)
    phone = db.Column(db.String(30), nullable=True)
    address = db.Column(db.Text, nullable=True)
    city = db.Column(db.String(100), nullable=True)
    bio = db.Column(db.Text, nullable=True)
    avatar_url = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class ShelterProfile(db.Model):
    __tablename__ = "shelter_profiles"

    shelter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), primary_key=True
    )
    shelter_name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(30), nullable=True)
    contact_email = db.Column(db.String(150), nullable=True)
    address = db.Column(db.Text, nullable=True)
    city = db.Column(db.String(100), nullable=True)
    description = db.Column(db.Text, nullable=True)
    website = db.Column(db.String(255), nullable=True)
    logo_url = db.Column(db.String(255), nullable=True)
    is_verified = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class ShelterVerification(db.Model):
    __tablename__ = "shelter_verifications"

    verification_id = db.Column(db.Integer, primary_key=True)
    shelter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    status = db.Column(db.String(20), nullable=False, default="PENDING")
    # PENDING, UNDER_REVIEW, INFO_REQUESTED, APPROVED, REJECTED
    remarks = db.Column(db.Text, nullable=True)
    application_data = db.Column(db.Text, nullable=True)  # JSON dossier + private doc metadata
    admin_checklist = db.Column(db.Text, nullable=True)   # JSON 5-point admin review checklist
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    submitted_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    shelter_user = db.relationship("User", foreign_keys=[shelter_id])
    reviewer = db.relationship("User", foreign_keys=[reviewed_by])


class UserPreference(db.Model):
    __tablename__ = "user_preferences"

    pref_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), unique=True, nullable=False
    )
    theme = db.Column(db.String(20), nullable=False, default="light")
    accent_color = db.Column(db.String(20), nullable=False, default="#0c806c")
    density = db.Column(db.String(20), nullable=False, default="comfortable")
    show_greeting = db.Column(db.Boolean, nullable=False, default=True)
    large_text = db.Column(db.Boolean, nullable=False, default=False)
    layout_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


# ─────────────────────────────────────────────────────────────────────────────
# Pets & Favorites
# ─────────────────────────────────────────────────────────────────────────────

class Pet(db.Model):
    __tablename__ = "pets"

    pet_id = db.Column(db.Integer, primary_key=True)
    shelter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    name = db.Column(db.String(100), nullable=False)
    species = db.Column(db.String(20), nullable=False, default="Dog", index=True)
    breed = db.Column(db.String(100), nullable=True)
    age_months = db.Column(db.Integer, nullable=False, default=0)
    sex = db.Column(db.String(20), nullable=False, default="Unknown")
    size = db.Column(db.String(20), nullable=False, default="Medium")
    color = db.Column(db.String(100), nullable=True)
    temperament = db.Column(db.Text, nullable=True)
    medical_notes = db.Column(db.Text, nullable=True)
    medical_certificate = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=True)
    is_vaccinated = db.Column(db.Boolean, nullable=False, default=False)
    is_neutered = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(20), nullable=False, default="Available", index=True)
    # Available, Pending, Adopted, Removed
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    photos = db.relationship(
        "PetPhoto",
        backref="pet",
        lazy="select",
        order_by="desc(PetPhoto.is_primary), asc(PetPhoto.photo_id)",
        cascade="all, delete-orphan",
    )
    applications = db.relationship(
        "AdoptionApplication", backref="pet", lazy="dynamic", cascade="all, delete-orphan"
    )
    favorites = db.relationship(
        "Favorite", backref="pet", lazy="dynamic", cascade="all, delete-orphan"
    )

    @property
    def primary_photo(self) -> str:
        if self.photos:
            return self.photos[0].photo_url
        return "images/pet-placeholder.png"

    @property
    def age_display(self) -> str:
        months = max(0, int(self.age_months or 0))
        if months < 12:
            return f"{months} mo" if months == 1 else f"{months} mos"
        years, rem = divmod(months, 12)
        y_str = f"{years} yr" if years == 1 else f"{years} yrs"
        if rem == 0:
            return y_str
        return f"{y_str} {rem} mo"

    @property
    def temperament_list(self) -> list[str]:
        if not self.temperament:
            return []
        return [t.strip() for t in self.temperament.split(",") if t.strip()]


class PetPhoto(db.Model):
    __tablename__ = "pet_photos"

    photo_id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(
        db.Integer, db.ForeignKey("pets.pet_id", ondelete="CASCADE"), nullable=False, index=True
    )
    photo_url = db.Column(db.String(255), nullable=False)
    is_primary = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class Favorite(db.Model):
    __tablename__ = "favorites"
    __table_args__ = (
        db.UniqueConstraint("adopter_id", "pet_id", name="uq_favorite_adopter_pet"),
    )

    favorite_id = db.Column(db.Integer, primary_key=True)
    adopter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    pet_id = db.Column(
        db.Integer, db.ForeignKey("pets.pet_id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


# ─────────────────────────────────────────────────────────────────────────────
# Adoption Applications & Appointments
# ─────────────────────────────────────────────────────────────────────────────

ACTIVE_APPLICATION_STATUSES = ("PENDING", "Submitted", "Under Review", "Validated", "Approved")


class AdoptionApplication(db.Model):
    __tablename__ = "adoption_applications"

    application_id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(
        db.Integer, db.ForeignKey("pets.pet_id", ondelete="CASCADE"), nullable=False, index=True
    )
    shelter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    adopter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    status = db.Column(db.String(30), nullable=False, default="Submitted", index=True)
    # Submitted, Under Review, Validated, Approved, Rejected, Cancelled, Withdrawn
    submitted_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    decided_by = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    screening_responses = db.Column(db.Text, nullable=True)  # JSON object
    message_to_shelter = db.Column(db.Text, nullable=True)
    decision_note = db.Column(db.Text, nullable=True)

    adopter = db.relationship("User", foreign_keys=[adopter_id])
    shelter = db.relationship("User", foreign_keys=[shelter_id])
    decider = db.relationship("User", foreign_keys=[decided_by])
    appointments = db.relationship(
        "Appointment", backref="application", lazy="dynamic", cascade="all, delete-orphan"
    )

    @property
    def is_cancellable(self) -> bool:
        return self.status in ("PENDING", "Submitted", "Under Review")

    @property
    def is_resolvable(self) -> bool:
        return self.status in ("PENDING", "Submitted", "Under Review", "Validated")


class Appointment(db.Model):
    __tablename__ = "appointments"
    __table_args__ = (
        db.UniqueConstraint(
            "application_id",
            "appointment_date",
            "appointment_time",
            name="uq_appointment_slot",
        ),
    )

    appointment_id = db.Column(db.Integer, primary_key=True)
    application_id = db.Column(
        db.Integer,
        db.ForeignKey("adoption_applications.application_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    pet_id = db.Column(
        db.Integer, db.ForeignKey("pets.pet_id", ondelete="CASCADE"), nullable=False, index=True
    )
    adopter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    veterinary_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    appointment_date = db.Column(db.Date, nullable=False)
    appointment_time = db.Column(db.Time, nullable=False)
    appointment_type = db.Column(db.String(80), nullable=False, default="Veterinary Consultation")
    notes = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=False, default="SCHEDULED")
    # SCHEDULED, CONFIRMED, COMPLETED, CANCELLED, RESCHEDULED
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    pet = db.relationship("Pet", foreign_keys=[pet_id])
    adopter = db.relationship("User", foreign_keys=[adopter_id])
    veterinary = db.relationship("User", foreign_keys=[veterinary_id])


# ─────────────────────────────────────────────────────────────────────────────
# Messaging & Notifications
# ─────────────────────────────────────────────────────────────────────────────

class Conversation(db.Model):
    __tablename__ = "conversations"
    __table_args__ = (
        db.UniqueConstraint("adopter_id", "shelter_id", name="uq_conversation_pair"),
    )

    conversation_id = db.Column(db.Integer, primary_key=True)
    adopter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    shelter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    pet_id = db.Column(
        db.Integer, db.ForeignKey("pets.pet_id", ondelete="SET NULL"), nullable=True
    )
    started_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    adopter = db.relationship("User", foreign_keys=[adopter_id])
    shelter = db.relationship("User", foreign_keys=[shelter_id])
    pet = db.relationship("Pet", foreign_keys=[pet_id])
    messages = db.relationship(
        "Message",
        backref="conversation",
        lazy="dynamic",
        order_by="asc(Message.sent_at)",
        cascade="all, delete-orphan",
    )


class Message(db.Model):
    __tablename__ = "messages"

    message_id = db.Column(db.Integer, primary_key=True)
    conversation_id = db.Column(
        db.Integer,
        db.ForeignKey("conversations.conversation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sender_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    receiver_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    message_text = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    sent_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    sender = db.relationship("User", foreign_keys=[sender_id])
    receiver = db.relationship("User", foreign_keys=[receiver_id])


class Notification(db.Model):
    __tablename__ = "notifications"

    notification_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    type = db.Column(db.String(50), nullable=False, default="info")
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=True)
    link = db.Column(db.String(255), nullable=True)
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


# ─────────────────────────────────────────────────────────────────────────────
# Community, Feedback, Admin Reports, Site Content & Audit Logs
# ─────────────────────────────────────────────────────────────────────────────

class CommunityPost(db.Model):
    __tablename__ = "community_posts"

    post_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    post_type = db.Column(db.String(20), nullable=False, default="INQUIRY", index=True)
    # EXPERIENCE, INQUIRY, ANNOUNCEMENT, SYSTEM
    title = db.Column(db.String(160), nullable=False)
    body = db.Column(db.Text, nullable=False)
    photo_url = db.Column(db.String(255), nullable=True)
    mention_all = db.Column(db.Boolean, nullable=False, default=False)
    is_pinned = db.Column(db.Boolean, nullable=False, default=False)
    is_hidden = db.Column(db.Boolean, nullable=False, default=False)
    comment_count = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, nullable=True, onupdate=utcnow)

    author = db.relationship("User", foreign_keys=[user_id])
    comments = db.relationship(
        "CommunityComment",
        backref="post",
        lazy="select",
        order_by="asc(CommunityComment.created_at)",
        cascade="all, delete-orphan",
    )


class CommunityComment(db.Model):
    __tablename__ = "community_comments"

    comment_id = db.Column(db.Integer, primary_key=True)
    post_id = db.Column(
        db.Integer, db.ForeignKey("community_posts.post_id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False
    )
    body = db.Column(db.Text, nullable=False)
    is_hidden = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    author = db.relationship("User", foreign_keys=[user_id])


class CommunityReport(db.Model):
    __tablename__ = "community_reports"

    report_id = db.Column(db.Integer, primary_key=True)
    post_id = db.Column(
        db.Integer, db.ForeignKey("community_posts.post_id", ondelete="SET NULL"), nullable=True
    )
    comment_id = db.Column(
        db.Integer, db.ForeignKey("community_comments.comment_id", ondelete="SET NULL"), nullable=True
    )
    reporter_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False
    )
    reason = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="OPEN", index=True)
    # OPEN, RESOLVED, DISMISSED
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    resolved_by = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)

    reporter = db.relationship("User", foreign_keys=[reporter_id])
    post = db.relationship("CommunityPost", foreign_keys=[post_id])


class UserFeedback(db.Model):
    __tablename__ = "user_feedback"

    feedback_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    rating = db.Column(db.Integer, nullable=False)  # 1..5
    title = db.Column(db.String(120), nullable=False)
    message = db.Column(db.Text, nullable=False)
    is_public = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    author = db.relationship("User", foreign_keys=[user_id])


class AdminReport(db.Model):
    __tablename__ = "admin_reports"

    report_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False
    )
    role = db.Column(db.String(20), nullable=False)
    category = db.Column(db.String(60), nullable=False)
    subject = db.Column(db.String(150), nullable=False)
    details = db.Column(db.Text, nullable=False)
    source_page = db.Column(db.String(80), nullable=False, default="dashboard")
    status = db.Column(db.String(20), nullable=False, default="PENDING", index=True)
    # PENDING, RESOLVED, DISMISSED
    admin_note = db.Column(db.String(500), nullable=True)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    reporter = db.relationship("User", foreign_keys=[user_id])
    reviewer = db.relationship("User", foreign_keys=[reviewed_by])


class AccountDeletionRequest(db.Model):
    __tablename__ = "account_deletion_requests"

    request_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    requested_by_role = db.Column(db.String(20), nullable=False, default="ADOPTER")
    status = db.Column(db.String(20), nullable=False, default="PENDING")
    # PENDING, CANCELLED, PROCESSED
    requested_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    scheduled_for = db.Column(db.DateTime, nullable=False)
    cancelled_at = db.Column(db.DateTime, nullable=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    note = db.Column(db.String(255), nullable=True)

    user = db.relationship("User", foreign_keys=[user_id])


class SiteContent(db.Model):
    __tablename__ = "site_content"

    content_key = db.Column(db.String(100), primary_key=True)
    content_value = db.Column(db.Text, nullable=False)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    username = db.Column(db.String(100), nullable=True)
    role = db.Column(db.String(50), nullable=True)
    action = db.Column(db.String(100), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)


class LoginAttempt(db.Model):
    __tablename__ = "auth_login_attempts"

    identifier_hash = db.Column(db.String(64), primary_key=True)
    ip_hash = db.Column(db.String(64), primary_key=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    window_started_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    locked_until = db.Column(db.DateTime, nullable=True, index=True)
