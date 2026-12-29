"""Seed PawAdopt Flask database with realistic demo accounts, pets, and content.

Safe to run multiple times — skips records that already exist.
Usage:
    python seed.py
"""

import json
import os
from datetime import date, time, timedelta

from app import app
from models import (
    AdopterProfile,
    AdoptionApplication,
    Appointment,
    AuditLog,
    CommunityComment,
    CommunityPost,
    Conversation,
    Favorite,
    Message,
    Notification,
    Pet,
    PetPhoto,
    ShelterProfile,
    ShelterVerification,
    SiteContent,
    User,
    UserFeedback,
    UserPreference,
    db,
    utcnow,
)


def available_sample_images() -> list[str]:
    folder = os.path.join(app.root_path, "static", "images", "pets")
    if not os.path.isdir(folder):
        return []
    files = sorted(
        f for f in os.listdir(folder) if f.lower().endswith((".jpg", ".jpeg", ".png", ".webp"))
    )
    return [f"images/pets/{f}" for f in files]


def run_seed() -> None:
    with app.app_context():
        db.create_all()

        # ── Default Site Content ──────────────────────────────────────────────
        defaults = {
            "homepage_banner_title": "Find a friend, give a home.",
            "homepage_banner_subtitle": (
                "PawAdopt connects loving adopters with local veterinary offices and shelters. "
                "Browse verified companions, apply online, and change a life today."
            ),
            "about_text": (
                "PawAdopt began with a simple question asked by four IT students from PUP Parañaque: "
                "what happens to the stray animals rescued by our local veterinary clinic when they have nowhere to go?"
            ),
            "support_email": "pawsadopt.pup@gmail.com",
            "support_facebook": "https://facebook.com/pawadopt.pup",
            "vet_portal_url": "https://www.facebook.com/paranaqueveterinaryservicesoffice",
        }
        for key, value in defaults.items():
            if not db.session.get(SiteContent, key):
                db.session.add(SiteContent(content_key=key, content_value=value))

        # ── Demo Accounts (one for each role + 1 pending vet) ─────────────────
        admin = User.query.filter_by(email="admin@pawadopt.com").first()
        if not admin:
            admin = User(
                role="ADMIN",
                approval_status="APPROVED",
                username="admin",
                email="admin@pawadopt.com",
                is_active=True,
                email_verified_at=utcnow(),
                privacy_accepted_at=utcnow(),
            )
            admin.set_password("Admin@123")
            db.session.add(admin)
            db.session.flush()
            db.session.add(UserPreference(user_id=admin.user_id))

        vet = User.query.filter_by(email="vet@pawadopt.com").first()
        if not vet:
            vet = User(
                role="SHELTER",
                approval_status="APPROVED",
                username="paranaque_vet",
                email="vet@pawadopt.com",
                is_active=True,
                email_verified_at=utcnow(),
                privacy_accepted_at=utcnow(),
            )
            vet.set_password("Vet@123")
            db.session.add(vet)
            db.session.flush()
            db.session.add(
                ShelterProfile(
                    shelter_id=vet.user_id,
                    shelter_name="Parañaque Veterinary Shelter",
                    phone="09171234567",
                    contact_email="vet@pawadopt.com",
                    address="San Antonio Valley, Parañaque City",
                    city="Parañaque City",
                    description="City-supported veterinary rescue clinic offering vaccinations, spay/neuter, and responsible rehoming.",
                    website="https://www.facebook.com/paranaqueveterinaryservicesoffice",
                    is_verified=True,
                )
            )
            db.session.add(
                ShelterVerification(
                    shelter_id=vet.user_id,
                    status="APPROVED",
                    remarks="Verified municipal veterinary partner.",
                )
            )
            db.session.add(UserPreference(user_id=vet.user_id))

        pending_vet = User.query.filter_by(email="pendingvet@pawadopt.com").first()
        if not pending_vet:
            pending_vet = User(
                role="VETERINARY",
                approval_status="PENDING",
                username="happy_paws_clinic",
                email="pendingvet@pawadopt.com",
                is_active=True,
                email_verified_at=utcnow(),
                privacy_accepted_at=utcnow(),
            )
            pending_vet.set_password("Vet@123")
            db.session.add(pending_vet)
            db.session.flush()
            db.session.add(
                ShelterProfile(
                    shelter_id=pending_vet.user_id,
                    shelter_name="Happy Paws Rescue Clinic",
                    phone="09189876543",
                    contact_email="pendingvet@pawadopt.com",
                    address="BF Homes, Parañaque City",
                    city="Parañaque City",
                    description="Community vet clinic awaiting admin verification.",
                    is_verified=False,
                )
            )
            db.session.add(
                ShelterVerification(
                    shelter_id=pending_vet.user_id,
                    status="PENDING",
                    remarks="Submitted PRC license for admin review.",
                )
            )

        adopter = User.query.filter_by(email="adopter@pawadopt.com").first()
        if not adopter:
            adopter = User(
                role="ADOPTER",
                approval_status="APPROVED",
                username="maria_adopter",
                email="adopter@pawadopt.com",
                is_active=True,
                email_verified_at=utcnow(),
                privacy_accepted_at=utcnow(),
            )
            adopter.set_password("Adopt@123")
            db.session.add(adopter)
            db.session.flush()
            db.session.add(
                AdopterProfile(
                    adopter_id=adopter.user_id,
                    full_name="Maria Santos",
                    phone="09175551234",
                    address="123 Molave St., Brgy. San Isidro, Parañaque City",
                    city="Parañaque City",
                    bio="Dog lover looking for a gentle indoor companion.",
                )
            )
            db.session.add(UserPreference(user_id=adopter.user_id))

        db.session.commit()

        # ── Seed Pets using real copied images from PawAdopt-main ─────────────
        images = available_sample_images()
        sample_pets = [
            {
                "name": "Krema",
                "species": "Dog",
                "breed": "Half Retriever",
                "age_months": 14,
                "sex": "Male",
                "size": "Medium",
                "color": "Cream & Tan",
                "temperament": "Gentle, Loyal, Playful",
                "medical_notes": "Anti-rabies and 5-in-1 vaccine complete. Dewormed.",
                "description": "Krema is a sweet, food-motivated buddy who loves afternoon walks and curling up beside his favorite humans.",
                "is_vaccinated": True,
                "is_neutered": True,
                "status": "Available",
            },
            {
                "name": "Mochi",
                "species": "Cat",
                "breed": "Domestic Shorthair",
                "age_months": 8,
                "sex": "Female",
                "size": "Small",
                "color": "Calico",
                "temperament": "Calm, Affectionate, Curious",
                "medical_notes": "Core vaccines up to date. Litter trained.",
                "description": "Mochi enjoys sunny windowsills, feather wands, and quiet purring sessions in the evening.",
                "is_vaccinated": True,
                "is_neutered": False,
                "status": "Available",
            },
            {
                "name": "Bantay",
                "species": "Dog",
                "breed": "Aspin",
                "age_months": 24,
                "sex": "Male",
                "size": "Medium",
                "color": "Brindle",
                "temperament": "Protective, Friendly, Smart",
                "medical_notes": "Healthy checkup, vaccinated and microchipped.",
                "description": "Rescued near the barangay park, Bantay quickly learned sit, stay, and how to give the warmest tail wags.",
                "is_vaccinated": True,
                "is_neutered": True,
                "status": "Available",
            },
            {
                "name": "Luna",
                "species": "Cat",
                "breed": "Puspin",
                "age_months": 11,
                "sex": "Female",
                "size": "Small",
                "color": "Grey Tabby",
                "temperament": "Independent, Sweet, Quiet",
                "medical_notes": "Spayed and vaccinated.",
                "description": "Luna is ideal for condo living — tidy, relaxed, and always greets you at the door after work.",
                "is_vaccinated": True,
                "is_neutered": True,
                "status": "Available",
            },
            {
                "name": "Tala",
                "species": "Dog",
                "breed": "Shih Tzu Mix",
                "age_months": 18,
                "sex": "Female",
                "size": "Small",
                "color": "White & Brown",
                "temperament": "Cheerful, Social, Cuddly",
                "medical_notes": "Vaccinated, grooming recommended every 6 weeks.",
                "description": "Tala gets along wonderfully with kids and other calm pets. She loves soft squeaky toys.",
                "is_vaccinated": True,
                "is_neutered": True,
                "status": "Available",
            },
            {
                "name": "Chico",
                "species": "Dog",
                "breed": "Golden Mix",
                "age_months": 9,
                "sex": "Male",
                "size": "Large",
                "color": "Golden",
                "temperament": "Energetic, Goofy, Loving",
                "medical_notes": "On second booster shot, dewormed.",
                "description": "Chico is a growing pup with boundless enthusiasm and a heart of gold. Best with an active household.",
                "is_vaccinated": True,
                "is_neutered": False,
                "status": "Pending",
            },
        ]

        created_pets: list[Pet] = []
        if Pet.query.count() == 0:
            for idx, info in enumerate(sample_pets):
                pet = Pet(shelter_id=vet.user_id, **info)
                db.session.add(pet)
                db.session.flush()
                if idx < len(images):
                    db.session.add(
                        PetPhoto(pet_id=pet.pet_id, photo_url=images[idx], is_primary=True)
                    )
                if idx + 1 < len(images) and idx < 2:
                    db.session.add(
                        PetPhoto(pet_id=pet.pet_id, photo_url=images[idx + 1], is_primary=False)
                    )
                created_pets.append(pet)
            db.session.commit()
        else:
            created_pets = Pet.query.order_by(Pet.pet_id.asc()).all()

        # ── Seed Sample Favorite, Application, Appointment, Conversation ──────
        if created_pets and Favorite.query.count() == 0:
            db.session.add(Favorite(adopter_id=adopter.user_id, pet_id=created_pets[0].pet_id))
            db.session.commit()

        if len(created_pets) >= 6 and AdoptionApplication.query.count() == 0:
            sample_screening = {
                "app_type": "Individual",
                "full_name": "Maria Santos",
                "sex": "Female",
                "dob": "1998-05-14",
                "civil_status": "Single",
                "address": "123 Molave St., Brgy. San Isidro, Parañaque City",
                "home_type": "House with Yard",
                "residence_status": "Owned",
                "phone": "09175551234",
                "emergency_contact_name": "Elena Santos",
                "emergency_contact_phone": "09175559876",
                "income": "₱31,000–60,000",
                "income_source": "Software Engineer",
                "owned_before": "Yes",
                "sick_policy": "Bring to Veterinarian immediately",
                "daily_alone_hours": "3–5 hrs",
                "has_current_pets": "No",
                "has_vet": "Yes",
                "vet_clinic": "Parañaque Animal Care Clinic",
                "why_adopt": "I work from home most days and want to give Chico a loving, active, and permanent home with regular vet care.",
                "home_visit_agreed": True,
                "privacy_consent": True,
                "privacy_consent_at": utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            }
            sample_app = AdoptionApplication(
                pet_id=created_pets[5].pet_id,
                shelter_id=vet.user_id,
                adopter_id=adopter.user_id,
                status="Validated",
                message_to_shelter=sample_screening["why_adopt"],
                screening_responses=json.dumps(sample_screening),
                decision_note="Great screening profile. Ready for meet-and-greet.",
                reviewed_at=utcnow(),
                decided_by=vet.user_id,
            )
            db.session.add(sample_app)
            db.session.flush()

            db.session.add(
                Appointment(
                    application_id=sample_app.application_id,
                    pet_id=created_pets[5].pet_id,
                    adopter_id=adopter.user_id,
                    veterinary_id=vet.user_id,
                    appointment_date=date.today() + timedelta(days=3),
                    appointment_time=time(10, 30),
                    appointment_type="Meet & Greet + Vet Briefing",
                    notes="Please bring a valid ID and a pet carrier/leash.",
                    status="CONFIRMED",
                )
            )
            db.session.commit()

        if Conversation.query.count() == 0 and created_pets:
            conv = Conversation(
                adopter_id=adopter.user_id,
                shelter_id=vet.user_id,
                pet_id=created_pets[0].pet_id,
            )
            db.session.add(conv)
            db.session.flush()
            db.session.add(
                Message(
                    conversation_id=conv.conversation_id,
                    sender_id=adopter.user_id,
                    receiver_id=vet.user_id,
                    message_text="Hello! Is Krema comfortable around apartment guests?",
                    is_read=True,
                )
            )
            db.session.add(
                Message(
                    conversation_id=conv.conversation_id,
                    sender_id=vet.user_id,
                    receiver_id=adopter.user_id,
                    message_text="Hi Maria! Yes, Krema is very gentle and warms up within minutes.",
                    is_read=False,
                )
            )
            db.session.commit()

        # ── Seed Community Posts, Public Stories & Notifications ──────────────
        if CommunityPost.query.count() == 0:
            p1 = CommunityPost(
                user_id=vet.user_id,
                post_type="ANNOUNCEMENT",
                title="Free Anti-Rabies Vaccination Drive This Weekend",
                body="Bring your rescued or newly adopted companions to the Parañaque Veterinary Shelter courtyard from 8:00 AM to 3:00 PM. Walk-ins are welcome!",
                is_pinned=True,
                comment_count=1,
            )
            p2 = CommunityPost(
                user_id=adopter.user_id,
                post_type="EXPERIENCE",
                title="Tips for your rescue pet's first week home",
                body="Set up a quiet corner, stick to consistent feeding times, and let your new friend explore at their own pace. Patience goes a long way!",
                comment_count=0,
            )
            db.session.add_all([p1, p2])
            db.session.flush()
            db.session.add(
                CommunityComment(
                    post_id=p1.post_id,
                    user_id=adopter.user_id,
                    body="Thank you for organizing this! Sharing with our neighbors.",
                )
            )
            db.session.commit()

        if UserFeedback.query.count() == 0:
            db.session.add_all(
                [
                    UserFeedback(
                        user_id=adopter.user_id,
                        rating=5,
                        title="Smooth and caring adoption process",
                        message="Applying through PawAdopt felt safe and organized. The shelter team guided us every step of the way until our pup settled right in.",
                        is_public=True,
                    ),
                    UserFeedback(
                        user_id=vet.user_id,
                        rating=5,
                        title="Helps us match rescues with responsible homes",
                        message="Having IDs, home photos, and screening answers in one place makes reviewing adoption applications much faster and more thorough.",
                        is_public=True,
                    ),
                ]
            )
            db.session.commit()

        if Notification.query.count() == 0:
            db.session.add_all(
                [
                    Notification(
                        user_id=adopter.user_id,
                        type="APPLICATION_VALIDATED",
                        title="Application validated for Chico",
                        message="Your adoption application was validated. Check your confirmed meet-and-greet schedule!",
                        link="/adopter/applications",
                    ),
                    Notification(
                        user_id=admin.user_id,
                        type="PENDING_VERIFICATION",
                        title="Veterinary account awaiting approval",
                        message="Happy Paws Rescue Clinic submitted a registration request.",
                        link="/admin/verifications",
                    ),
                ]
            )
            db.session.commit()

        if AuditLog.query.count() == 0:
            db.session.add(
                AuditLog(
                    user_id=admin.user_id,
                    username=admin.username,
                    role=admin.role,
                    action="seed_database",
                    details="Initialized demo users, pets, community posts, and sample workflow records.",
                    ip_address="127.0.0.1",
                    user_agent="seed.py",
                )
            )
            db.session.commit()

        print("PawAdopt Flask database seeded successfully!")
        print("Demo Accounts:")
        print("  Admin        : admin@pawadopt.com   / Admin@123")
        print("  Shelter/Vet  : vet@pawadopt.com     / Vet@123")
        print("  Adopter      : adopter@pawadopt.com / Adopt@123")
        print("  Pending Vet  : pendingvet@pawadopt.com / Vet@123 (awaiting admin approval)")


if __name__ == "__main__":
    run_seed()
