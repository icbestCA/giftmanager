from flask import Flask, abort, render_template, request, redirect, url_for, session, flash, make_response, get_flashed_messages, request, jsonify, send_from_directory
import smtplib
import requests
import ssl
import string
from email.headerregistry import Address
from email.message import EmailMessage
from functools import wraps
from mailjet_rest import Client
from datetime import datetime, timedelta
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from authlib.integrations.flask_client import OAuth
import json, secrets
import os
import random
import re
import shutil
from PIL import Image
from pathlib import Path
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from requests.packages.urllib3.exceptions import InsecureRequestWarning
from flask_babel import Babel, gettext as _

import python_avatars

# Disable SSL warnings to clean up your logs
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)


# Config: settings.json (non-secrets) + environment variables (secrets)
#
# Priority for every read_env_variable() call:
#   1. os.environ  — Docker/system env vars ALWAYS win/overrides all else (secrets AND settings)
#   2. settings.json — UI-saved values (non-secrets only)
#   3. hardcoded default
#
# Secrets (never written to settings.json):
#   SECRET_KEY, MAILJET_API_KEY, MAILJET_API_SECRET, SMTP_PASSWORD,
#   SMTP_PASSWORD_FILE, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET
#
# Everything else lives in ./data/settings.json and is editable via the UI.
#
# Migration: on first boot, if settings.json is missing, the legacy ./data/.env
# is read automatically — secrets are promoted to os.environ, everything else
# is written to settings.json. Transparent, no user action required.


_DATA_DIR = Path("./data")
_SETTINGS_PATH = _DATA_DIR / "settings.json"
_LEGACY_ENV_PATH = _DATA_DIR / ".env"

_SECRET_KEYS = {
    "SECRET_KEY", "MAILJET_API_KEY", "MAILJET_API_SECRET",
    "SMTP_PASSWORD", "SMTP_PASSWORD_FILE",
    "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET",
}

_SETTINGS_DEFAULTS = {
    "SYSTEM_EMAIL": "",
    "SMTP_HOST": "",
    "SMTP_PORT": "587",
    "SMTP_USE_TLS": "true",
    "SMTP_USE_SSL": "false",
    "DELETE_DAYS": "30",
    "OIDC_SERVER_METADATA_URL": "",
    "OIDC_LOGOUT_URL": "",
    "PRIMARY_OIDC_FIELD": "email",
    "SECONDARY_OIDC_FIELD": "preferred_username",
    "PRIMARY_DB_FIELD": "email",
    "SECONDARY_DB_FIELD": "username",
    "ENABLE_AUTO_REGISTRATION": "false",
    "LOGIN_PAGE_MESSAGE": "No account? Contact a family member to create an account!",
    "ENABLE_DEFAULT_LOGIN": "true",
    "REORDERING": "true",
    "IMGENABLED": "false",
    "ENABLE_LINK_SHARING": "true",
    "ENABLE_SELF_REGISTRATION": "false",
    "JOINING_CODE": "",
    "CURRENCY_SYMBOL": "$",
    "CURRENCY_POSITION": "before",
    "HIDE_PURCHASER": "user_choice",
    "DELETED_IDEA_EMAIL_SUBJECT": "IDEAS DELETED",
    "DELETED_IDEA_EMAIL_BODY": "This idea, '{idea_name}', has been deleted but you already BOUGHT IT.",
    "SECRET_SANTA_EMAIL_SUBJECT": "Your Secret Santa assignment is ready!",
    "SECRET_SANTA_EMAIL_BODY": (
        "Hi {recipient_name},\n\n"
        "You've been added to the Secret Santa pool \"{pool_name}\".\n"
        "You're buying a gift for: {giftee_name}\n\n"
        "Happy gifting!"
    ),
}

def _parse_dotenv_file(path: Path) -> dict:
    result = {}
    try:
        with open(path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, _, value = line.partition('=')
                key = key.strip()
                value = value.strip()
                if value and len(value) >= 2 and value[0] in ('"', "'") and value[-1] == value[0]:
                    value = value[1:-1]
                result[key] = value
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"[config] Warning: could not parse {path}: {e}")
    return result

def _load_or_migrate_settings() -> dict:

    _DATA_DIR.mkdir(parents=True, exist_ok=True)

    if not _SETTINGS_PATH.exists():
        print("[config] settings.json not found — running one-time migration from legacy .env")
        legacy = _parse_dotenv_file(_LEGACY_ENV_PATH)

        # Promote secrets from legacy .env into os.environ (in-process only)
        for key in _SECRET_KEYS:
            if key in legacy and not os.environ.get(key):
                os.environ[key] = legacy[key]
                print(f"[config] Migrated secret {key} → os.environ")

        # Build settings.json from defaults + non-secret legacy values
        settings = dict(_SETTINGS_DEFAULTS)
        for key, value in legacy.items():
            if key not in _SECRET_KEYS:
                settings[key] = value

        with open(_SETTINGS_PATH, 'w') as f:
            json.dump(settings, f, indent=2)
        print(f"[config] settings.json created at {_SETTINGS_PATH}")
    else:
        with open(_SETTINGS_PATH, 'r') as f:
            settings = json.load(f)
        # Backfill any keys added in newer app versions
        changed = False
        for key, default in _SETTINGS_DEFAULTS.items():
            if key not in settings:
                settings[key] = default
                changed = True
        if changed:
            with open(_SETTINGS_PATH, 'w') as f:
                json.dump(settings, f, indent=2)

    return settings

# Loaded once at startup — module-level dict mutated by save_setting()
_settings: dict = _load_or_migrate_settings()


def read_env_variable(key, default=None):

    env_val = os.environ.get(key)
    if env_val is not None:
        return env_val
    if key not in _SECRET_KEYS:
        return _settings.get(key, default)
    return default


def save_setting(key: str, value: str):

    if key in _SECRET_KEYS:
        print(f"[config] Ignored attempt to save secret '{key}' to settings.json — set it as an env var.")
        return
    if os.environ.get(key) is not None:
        print(f"[config] Note: '{key}' is overridden by an environment variable; UI-saved value will be ignored.")
    _settings[key] = value
    with open(_SETTINGS_PATH, 'w') as f:
        json.dump(_settings, f, indent=2)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get("SECRET_KEY", "changethis-set-SECRET_KEY-env-var")
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['DATA'] = "./data"

app.config['IDEAS_FILE'] = Path(app.config['DATA'], 'ideas.json')
app.config['USERS_FILE'] = Path(app.config['DATA'], 'users.json')
app.config['AVATAR_DIR'] = Path(app.config['DATA'], 'avatars')

app.config['AVATAR_CLAIM_TIMEOUT'] = 3600 # in seconds
ph = PasswordHasher()


babel = Babel()

SUPPORTED_LANGUAGES = [
    ('en', 'English'),
    ('fr', 'Français')
]
_SUPPORTED_CODES = {code for code, _ in SUPPORTED_LANGUAGES}

def get_locale():
    lang = read_env_variable("LANGUAGE", "en")
    return lang if lang in _SUPPORTED_CODES else "en"

babel.init_app(app, locale_selector=get_locale)



def prepopulate_file(filename: str, data: str):
    if Path(filename).exists():
        return

    # Prepopulate user data
    Path(filename).parent.mkdir(exist_ok=True, parents=True)
    with open(filename, 'w') as file:
        file.write(data)

prepopulate_file(app.config['IDEAS_FILE'], """
        [
            {
                "user_id": "demo",
                "gift_idea_id": 1,
                "gift_name": "Default",
                "description": "dont delete",
                "link": "icbest.ca",
                "added_by": "demo",
                "bought_by": ""
            }
        ]""")

prepopulate_file(app.config['USERS_FILE'], """
        [
        ]""")

# Setup directory for avatars
try:
    os.mkdir(app.config['AVATAR_DIR'])
except FileExistsError:
    # If the directory already exists, we don't need to do anything
    pass
for i in range(1, 9):
    shutil.copy(Path("static", "icons",f"avatar{i}.png"), Path(app.config['AVATAR_DIR'], f"avatar{i}.png"))

def load_gift_ideas():
    with open(app.config['IDEAS_FILE'], 'r') as file:
        return json.load(file)

def save_gift_ideas(gift_ideas):
    with open(app.config['IDEAS_FILE'], 'w') as file:
        json.dump(gift_ideas, file, indent=4)

def load_users():
    with open(app.config['USERS_FILE'], 'r') as file:
        return json.load(file)

def save_users(users):
    with open(app.config['USERS_FILE'], 'w') as file:
        json.dump(users, file, indent=4)


# Define a decorator for requiring authentication
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            flash(_('Please log in first.'), 'warning')
            return redirect(url_for('login'))
        
        # Check if user is a guest and route doesn't allow guests
        if is_guest_user(session['username']):
            # Check if the route has @guest_allowed decorator
            if not getattr(f, '_guest_allowed', False):
                flash(_('This feature is not available for guest users.'), 'danger')
                return redirect(url_for('dashboard'))
        
        return f(*args, **kwargs)
    return decorated_function

@app.after_request
def drop_unread_flashes(response):
    if response.status_code == 200 and response.mimetype == 'text/html':
        session.pop('_flashes', None)
    return response


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check if the user is logged in
        if 'username' not in session:
            flash(_('Please log in first.'), 'warning')
            return redirect(url_for('login'))

        # Load users from the JSON file
        users = load_users()

        # Find the user based on the username stored in the session
        user = next((u for u in users if u['username'] == session['username']), None)

        # Check if the user exists and is an admin
        if not user or not user.get('admin'):
            flash(_('Admin access required.'), 'danger')
            return redirect(url_for('dashboard'))

        # Continue to the original function if the user is an admin
        return f(*args, **kwargs)
    
    return decorated_function

def is_guest_user(username):
    """Check if a user is a guest"""
    users = load_users()
    user = next((u for u in users if u['username'] == username), None)
    return user and user.get('guest', False)

def guest_allowed(f):
    """Decorator to allow guest users access to specific routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            flash(_('Please log in first.'), 'warning')
            return redirect(url_for('login'))
        
        # Check if user is a guest
        if is_guest_user(session['username']):
            return f(*args, **kwargs)
        else:
            # Regular users can always access guest-allowed routes
            return f(*args, **kwargs)
    
    # Mark this function as guest allowed
    decorated_function._guest_allowed = True
    return decorated_function

@app.route('/manifest.json')
def manifest():
    return send_from_directory('static', 'manifest.json')

@app.route('/sw.js')
def service_worker():
    response = make_response(send_from_directory('static', 'sw.js'))
    response.headers['Cache-Control'] = 'no-cache'
    return response

@app.route('/favicon.ico')
def favicon():
    # Redirect to an external URL where your PNG favicon is hosted
    return redirect("https://r2.icbest.ca/favicon-32x32.png")

@app.route('/avatars/')
@app.route('/avatars/<path:filename>')
@login_required
@guest_allowed
def show_avatar(filename=""):
    base = Path(app.config['AVATAR_DIR'])

    filename = Path(filename).name  # ← trims folders safely

    avatar = base / filename

    if avatar.is_file():
        return send_from_directory(base, filename)

    return send_from_directory(base, 'avatar1.png')


@app.route('/change_email', methods=['POST'])
@login_required
def change_email():
    # Load users from JSON
    users = load_users()

    # Get the new email from the form
    new_email = request.form['new_email']

    # Update the user's email in the loaded data
    for user in users:
        if user['username'] == session['username']:
            user['email'] = new_email
            break
    else:
        flash(_('User not found.'), 'danger')
        return redirect(url_for('dashboard'))

    # Save the updated data back to the JSON file
    save_users(users)

    flash(_('Email updated successfully.'), 'success')
    return redirect(url_for('dashboard'))

@app.route('/change_user_grouping', methods=['POST'])
@login_required
def change_user_grouping():
    # Load users from JSON
    users = load_users()

    # Get new grouping setting from the form
    if 'user_grouping' in request.form.keys():
        grouping = request.form['user_grouping']
    else:
        grouping = 'false'

    for user in users:
        if user['username'] == session['username']:
            user['dashboard_user_grouping'] = 'true' if grouping == 'true' else 'false'
            break
    else:
        flash(_('User not found.'), 'danger')
        return redirect(url_for('dashboard'))

    # Save the updated data back to the JSON file
    save_users(users)

    return redirect(url_for('dashboard'))

def get_currency_symbol():
    return read_env_variable("CURRENCY_SYMBOL", "$")

def get_currency_position():
    return read_env_variable("CURRENCY_POSITION", "before")

def format_currency(amount):
    symbol = get_currency_symbol()
    position = get_currency_position()
    
    if position == 'after':
        return f"{amount}{symbol}"
    else:  # before (default)
        return f"{symbol}{amount}"


@app.context_processor
def utility_processor():
    return dict(
        get_full_name=get_full_name, 
        format_currency=format_currency,
        get_currency_symbol=get_currency_symbol,
        get_currency_position=get_currency_position,
        generate_share_url=generate_share_url
    )


#OIDC SUPPORT
oauth = OAuth(app)
oauth.register(
    name="keycloak",
    client_id=read_env_variable("OIDC_CLIENT_ID"),
    client_secret=read_env_variable("OIDC_CLIENT_SECRET"),
    server_metadata_url=read_env_variable("OIDC_SERVER_METADATA_URL"),
    client_kwargs={"scope": "openid profile email phone"},
)

@app.route('/login_oidc')
def login_oidc():
    # Determine the scheme from headers (in case behind reverse proxy)
    forwarded_proto = request.headers.get('X-Forwarded-Proto', request.scheme)
    scheme = forwarded_proto.split(',')[0].strip()  # Handle multi-value headers

    # Generate external HTTPS redirect_uri manually
    redirect_uri = url_for("auth", _external=True, _scheme=scheme)

    # Create nonce and state
    nonce = secrets.token_urlsafe(16)
    state = secrets.token_urlsafe(16)

    # Store in session
    session["nonce"] = nonce
    session["state"] = state

    # Perform OIDC authorization redirect
    return oauth.keycloak.authorize_redirect(redirect_uri, nonce=nonce, state=state)

@app.route("/auth")
def auth():
    """Handle OIDC authentication and user lookup."""
    # Verify state parameter to prevent CSRF
    state = request.args.get("state")
    saved_state = session.pop("state", None)
    if state != saved_state:
        flash(_("Authorization failed: invalid state."), "danger")
        return redirect(url_for("login"))
    
    try:
        # Retrieve the access token from OIDC provider
        token = oauth.keycloak.authorize_access_token()
    except Exception as e:
        flash(_("OIDC authorization failed."), "danger")
        return redirect(url_for("login"))
    
    # Pop nonce from session after use
    nonce = session.pop("nonce", None)
    
    try:
        # Parse ID token and retrieve user info
        user_info = oauth.keycloak.parse_id_token(token, nonce=nonce)
    except Exception as e:
        flash(_("Failed to parse user information."), "danger")
        return redirect(url_for("login"))
    
    # Retrieve fields dynamically from the environment
    primary_oidc_field = read_env_variable("PRIMARY_OIDC_FIELD", "").lower()
    secondary_oidc_field = read_env_variable("SECONDARY_OIDC_FIELD", "").lower()
    primary_db_field = read_env_variable("PRIMARY_DB_FIELD", "").lower()
    secondary_db_field = read_env_variable("SECONDARY_DB_FIELD", "").lower()

    # Get field values from OIDC user info
    primary_oidc_value = user_info.get(primary_oidc_field)
    secondary_oidc_value = user_info.get(secondary_oidc_field)

    # Load users from the JSON file
    users = load_users()

    # Find user in the database based on OIDC fields
    user_in_db = None
    if primary_oidc_value:
        user_in_db = next(
            (user for user in users if user.get(primary_db_field, "").lower() == primary_oidc_value.lower()), 
            None
        )
    if not user_in_db and secondary_oidc_value:
        user_in_db = next(
            (user for user in users if user.get(secondary_db_field, "").lower() == secondary_oidc_value.lower()), 
            None
        )

    if user_in_db:
        # Log in the user by setting the session
        session["username"] = user_in_db["username"]
        flash(_("Login successful with OIDC!"), "login_success")
        return redirect(url_for("dashboard"))
    
    # Handle auto-registration if enabled
    if read_env_variable("ENABLE_AUTO_REGISTRATION", "false").lower() == "true":
        # Create a new user profile
        new_user = {
            "username": user_info.get("preferred_username"),
            "email": user_info.get("email"),
            "full_name": user_info.get("name"),
            "admin": False,
        }
        users.append(new_user)
        save_users(users)  # Save the updated users list
        session["username"] = new_user["username"]
        
        flash(_("New profile created. Please complete your profile setup."), "info")
        return redirect(url_for("setup_profile"))  # Redirect to profile setup page

    flash(_("User not found and auto-registration is disabled."), "danger")
    return redirect(url_for("login"))
    

@app.route("/setup_profile", methods=["GET", "POST"])
def setup_profile():
    """Route to handle profile setup after OIDC login."""
    # Load users from JSON
    users = load_users()

    # Retrieve the logged-in username from the session
    username = session.get("username")
    
    # Find the user in `users.json`
    user = next((u for u in users if u["username"] == username), None)
    
    if not user:
        flash(_("User not found."), "danger")
        return redirect(url_for("login"))

    # Redirect if the avatar URL is already set
    if user.get("avatar"):
        flash(_("Profile setup not required. Avatar already set."), "info")
        return redirect(url_for("dashboard"))
    
    # Check if default login is enabled
    enable_default_login = read_env_variable("ENABLE_DEFAULT_LOGIN", "true").lower() == "true"

    if request.method == "POST":
        # Handle form submission to update profile details
        password = request.form.get("password")
        if enable_default_login and password:
            user["password"] = password_hash(password)

        user["birthday"] = request.form["birthday"]
        user["avatar"] = request.form["avatar"]
        
        # Update full name if provided
        user["full_name"] = request.form.get("full_name", user.get("full_name"))
        
        # Save the updated user list to `users.json`
        save_users(users)
        
        flash(_("Profile setup complete!"), "success")
        return redirect(url_for("dashboard"))

    # Prefill data for the user (including OIDC data)
    oidc_user_info = {
        "full_name": user.get("full_name", ""),
        "email": user.get("email", "")
    }

    return render_template("setup_profile.html", user=user, oidc_user_info=oidc_user_info, enable_default_login=enable_default_login)

#OIDC END

@app.route('/')
def index():

    # Redirect logged-in users to the dashboard
    if 'username' in session:
        return redirect(url_for('dashboard'))

    try:
        # Load users from the JSON file
        users = load_users()

        # Redirect to setup if there are no users
        if not users:
            return redirect(url_for('setup'))
    except (json.JSONDecodeError, FileNotFoundError) as e:
        # Handle errors and redirect to setup if user file is missing or corrupted
        flash(_("Error reading users.json: %(error)s", error=str(e)), 'danger')
        return redirect(url_for('setup'))

    # Redirect to login if no session exists and setup is complete
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    guests_exist_flag = guests_exist()
    enable_default_login = read_env_variable('ENABLE_DEFAULT_LOGIN', 'true').lower() == 'true'
    enable_self_registration = read_env_variable('ENABLE_SELF_REGISTRATION', 'false').lower() == 'true'


    # For GET requests, render the login page
    oidc_client_id = read_env_variable("OIDC_CLIENT_ID")  # Get OIDC Client ID
    oidc_enabled = bool(oidc_client_id)  # Check if OIDC is enabled
    login_message = read_env_variable("LOGIN_PAGE_MESSAGE") or "No account? Contact a family member to create an account."
    # If default login is disabled, render an OIDC-only login page
    if not enable_default_login:
        return render_template("oidc_only.html", guests_exist=guests_exist_flag)

    if request.method == 'POST':
        input_username = request.form['username'].lower()  # Ensure case-insensitivity
        password = request.form['password']

        try:
            # Load users from the JSON file
            users = load_users()

            # Authenticate user
            for user in users:
                if user['username'].lower() == input_username:
                    if user.get('shared_list', False):
                        flash(_('User does not exist'), 'login_error')
                        return render_template(
                            'login.html',
                            oidc_enabled=oidc_enabled,
                            login_message=login_message,
                            guests_exist=guests_exist_flag,
                            enable_self_registration=enable_self_registration
                        )
                    # Verify the password hash
                    if verify_password(user['password'], password):
                        session['username'] = user['username']
                        flash(_('Login successful!'), 'login_success')
                        return redirect(url_for('dashboard'))
                    else:
                        flash(_('Wrong password'), 'login_error')
                        return render_template('login.html', oidc_enabled=oidc_enabled, login_message=login_message, guests_exist=guests_exist_flag, enable_self_registration=enable_self_registration)

            # No matching username found
            flash(_('User does not exist'), 'login_error')
        except (json.JSONDecodeError, FileNotFoundError) as e:
            flash(_('Error reading users.json: %(error)s', error=str(e)), 'login_error')
            
    
    return render_template("login.html", oidc_enabled=oidc_enabled, login_message=login_message, guests_exist=guests_exist_flag, enable_self_registration=enable_self_registration)

def guests_exist():
    """Check if any guest users exist in the system"""
    users = load_users()
    return any(user.get('guest') for user in users)

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Self-registration page for new users"""
    # Check if self-registration is enabled
    if not read_env_variable('ENABLE_SELF_REGISTRATION', 'false').lower() == 'true':
        flash(_('Self-registration is not enabled. Please contact an administrator.'), 'danger')
        return redirect(url_for('login'))
    
    # Get joining code for template
    joining_code = read_env_variable('JOINING_CODE', '')
    
    if request.method == 'POST':
        # Get form data
        username = request.form['username'].lower().strip()
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        full_name = request.form['full_name'].strip()
        email = request.form.get('email', '').strip()
        birthday = request.form.get('birthday', '')
        avatar = request.form.get('avatar', 'icons/avatar1.png')
        submitted_joining_code = request.form.get('joining_code', '')
        
        # Validate joining code if one is set in environment
        if joining_code and submitted_joining_code != joining_code:
            flash(_('Invalid joining code. Please check with your family.'), 'danger')
            return render_template('register.html', joining_code=joining_code)
        
        # Validate required input
        if not username or not password or not full_name:
            flash(_('Please fill in all required fields.'), 'danger')
            return render_template('register.html', joining_code=joining_code)
        
        if password != confirm_password:
            flash(_('Passwords do not match.'), 'danger')
            return render_template('register.html', joining_code=joining_code)
        
        # No password complexity requirements
        
        # Load existing users
        users = load_users()
        
        # Check for duplicate username
        if any(user['username'].lower() == username for user in users):
            flash(_('Username already exists. Please choose a different one.'), 'danger')
            return render_template('register.html', joining_code=joining_code)
        
        # Check for duplicate email only if email is provided
        if email and any(user.get('email', '').lower() == email.lower() for user in users):
            flash(_('Email already registered. Please use a different email or contact support.'), 'danger')
            return render_template('register.html', joining_code=joining_code)
        
        # Create new user
        new_user = {
            "username": username,
            "password": password_hash(password),
            "full_name": full_name,
            "email": email,  # Can be empty
            "birthday": birthday,  # Can be empty
            "avatar": avatar,
            "admin": False,
            "guest": False,
            "groups": []  # New users start with no groups by default
        }
        
        # Add user to database
        users.append(new_user)
        save_users(users)
        
        flash(_('Registration successful! You can now log in.'), 'success')
        return redirect(url_for('login'))
    
    # GET request - show registration form
    return render_template('register.html', joining_code=joining_code)


@app.route('/add_idea/', defaults={'selected_user_id': None}, methods=['GET', 'POST'])
@app.route('/add_idea/<path:selected_user_id>', methods=['GET', 'POST'])
@login_required
def add_idea(selected_user_id):
    gift_ideas_data = load_gift_ideas()
    users = load_users()

    current_user = session['username']
    current_user_data = next((u for u in users if u["username"] == current_user), None)
    if not current_user_data:
        flash(_("Current user not found."), "danger")
        return redirect(url_for('dashboard'))

    current_user_groups = current_user_data.get("groups", [])

    user_list = [
        {"full_name": u["full_name"], "username": u["username"]}
        for u in users
        if not u.get('guest')
        and (
            not current_user_groups
            or not u.get("groups")
            or any(g in u.get("groups", []) for g in current_user_groups)
        )
    ]

    if request.method == 'POST':
        user = request.form['user']
        name = request.form['name']
        description = request.form.get('description', '')
        link = request.form.get('link', '')
        value = request.form.get('value', None)
        image_path = request.form.get('imagePath', '')
        added_by = session.get('username')

        largest_gift_idea_id = max((i['gift_idea_id'] for i in gift_ideas_data), default=0)

        custom_fields = {}
        for key in request.form.keys():
            if key.startswith('custom_field_key_'):
                field_num = key.split('_')[-1]
                field_key = request.form.get(f'custom_field_key_{field_num}', '').strip()
                field_value = request.form.get(f'custom_field_value_{field_num}', '').strip()
                if field_key and field_value:
                    custom_fields[field_key] = field_value

        gift_ideas_data.append({
            'user_id': user,
            'gift_idea_id': largest_gift_idea_id + 1,
            'gift_name': name,
            'description': description,
            'link': link,
            'value': value,
            'added_by': added_by,
            'bought_by': None,
            'image_path': image_path,
            'custom_fields': custom_fields,
            'last_updated': datetime.now().isoformat(),
        })
        save_gift_ideas(gift_ideas_data)

        flash(_('Idea "%(name)s" added for user %(user)s by %(added_by)s!', name=name, user=user, added_by=added_by), 'success')
        return redirect(url_for('user_gift_ideas', selected_user_id=user))

    imgenabled = read_env_variable('IMGENABLED', 'true').lower() == 'true'
    return render_template('add_idea.html', user_list=user_list,
                           default_user=selected_user_id, imgenabled=imgenabled)


@app.route('/delete_idea/<int:idea_id>', methods=['DELETE'])
@login_required
def delete_idea(idea_id):
    # Load gift ideas using helper function
    gift_ideas_data = load_gift_ideas()
    users = load_users()
    

    # Find the idea by its ID
    idea = find_idea_by_id(gift_ideas_data, idea_id)
    shared_list = next((user for user in users if user['username'] == idea['user_id'] and user.get('shared_list')), None)

    if idea:
        current_user_username = session['username']  # Use 'username' from the session

# Check if the idea was added by the current user, if it's in their list, OR if they're a member of the shared list

        # Check if the idea was added by the current user or if it's in their list
        if idea['added_by'] == current_user_username or idea['user_id'] == current_user_username or (shared_list and current_user_username in shared_list.get('list_members', [])):
            # Check if the idea is bought
            if idea['bought_by']:
                # Send an email to the buyer using SMTP
                send_email_to_buyer(idea['bought_by'], f'{idea["gift_name"]}')

            # Delete the idea
            gift_ideas_data.remove(idea)

            # Save the updated list of gift ideas using the helper function
            save_gift_ideas(gift_ideas_data)

            return '', 204  # Return a response with HTTP status code 204 (no content)
        else:
            flash(_('You are not authorized to delete this idea.'), 'danger')
    else:
        flash(_('Idea not found'), 'danger')

    return '', 403  # Return a response with HTTP status code 403 (forbidden)

def get_user_email_by_username(username):
    # Use the helper function to load users
    users = load_users()

    # Find the user by username
    user = next((u for u in users if u['username'] == username), None)
    return user.get('email') if user else None

def send_smtp_email(message):
    security = read_env_variable("SMTP_SECURITY", "starttls").lower()
    if security not in ("starttls", "ssl", "none"):
        raise ValueError("Invalid SMTP_SECURITY")
    host = read_env_variable("SMTP_HOST", "").strip()
    port = int(read_env_variable("SMTP_PORT", "465" if security == "ssl" else "587"))
    if not host or not 1 <= port <= 65535:
        raise ValueError("Invalid SMTP host or port")

    username = read_env_variable("SMTP_USERNAME", "")
    password = read_env_variable("SMTP_PASSWORD", "")
    password_file = read_env_variable("SMTP_PASSWORD_FILE", "")
    if password and password_file:
        raise ValueError("Set SMTP_PASSWORD or SMTP_PASSWORD_FILE, not both")
    if password_file:
        password = Path(password_file).read_text().rstrip("\r\n")
    if bool(username) != bool(password):
        raise ValueError("SMTP authentication requires both username and password")
    if username and security == "none":
        raise ValueError("SMTP authentication requires TLS")

    context = ssl.create_default_context()
    if security == "ssl":
        connection = smtplib.SMTP_SSL(host, port, timeout=10, context=context)
    else:
        connection = smtplib.SMTP(host, port, timeout=10)
    with connection as smtp:
        if security == "starttls":
            smtp.starttls(context=context)
        if username:
            smtp.login(username, password)
        return not smtp.send_message(message)


def send_email(recipient, subject, text):
    provider = read_env_variable("EMAIL_PROVIDER", "mailjet").lower()
    if provider not in ("mailjet", "smtp"):
        raise ValueError("Invalid EMAIL_PROVIDER")
    api_key = read_env_variable("MAILJET_API_KEY", "")
    api_secret = read_env_variable("MAILJET_API_SECRET", "")
    if provider == "mailjet" and not (api_key and api_secret):
        return False

    sender = read_env_variable("SYSTEM_EMAIL", "")
    if not sender or not recipient:
        raise ValueError("Sender and recipient addresses are required")
    # A single mailbox per field prevents extra recipients/header injection.
    message = EmailMessage()
    message["From"] = Address("GiftManager", addr_spec=sender)
    message["To"] = Address(addr_spec=recipient)
    if not all(address.domain for header in ("From", "To") for address in message[header].addresses):
        raise ValueError("Email addresses must include a domain")
    message["Subject"] = subject
    message.set_content(text)
    if provider == "smtp":
        return send_smtp_email(message)

    mailjet = Client(auth=(api_key, api_secret), version='v3.1')
    response = mailjet.send.create(data={"Messages": [{
        "From": {"Email": sender, "Name": "GiftManager"},
        "To": [{"Email": recipient, "Name": "Buyer Name"}],
        "Subject": subject,
        "TextPart": text,
    }]})
    return response.status_code == 200


def send_email_to_buyer(buyer_username, idea_name, message_subject=None):
    buyer_email = get_user_email_by_username(buyer_username)
    if not buyer_email:
        return False

    if not message_subject:
        message_subject = read_env_variable(
            "DELETED_IDEA_EMAIL_SUBJECT", "IDEAS DELETED"
        )

    body_template = read_env_variable(
        "DELETED_IDEA_EMAIL_BODY",
        "This idea, '{idea_name}', has been deleted but you already BOUGHT IT.",
    )
    try:
        text = body_template.format(idea_name=idea_name)
    except (KeyError, IndexError, ValueError) as e:
        app.logger.warning("Invalid email template placeholder: %s", e)
        text = f"This idea, '{idea_name}', has been deleted but you already BOUGHT IT."

    try:
        return send_email(buyer_email, message_subject, text)
    except Exception as error:
        app.logger.warning("Email notification failed (%s).", type(error).__name__)
        return False

@app.route('/logout')
def logout():
    session.clear()  # Clear all session data
    response = make_response(redirect(url_for('login')))
    expires = datetime.utcnow() + timedelta(seconds=5)
    response.set_cookie('session', '', expires=expires)  # Set the session cookie to expire in 5 seconds
    return response


@app.route('/dashboard')
@login_required
@guest_allowed
def dashboard():
    
    # Read user data from the JSON file
    users = load_users()

    # Get the current user's data from the session
    current_user = next((user for user in users if user['username'] == session['username']), None)
    
    if not current_user:
        flash(_('User data not found'), 'danger')
        return redirect(url_for('login'))

    # Check if current user is a guest
    is_guest = current_user.get('guest', False)
    
    # Initialize visible_users
    visible_users = []

    # Initialize groups, that current user is a member of (to be filled down below)
    member_groups = []
    
    # Get boolean setting from user, if the dashboard should show the users grouped
    show_groups = (current_user.get('dashboard_user_grouping', 'false') == 'true')
    
    if is_guest:
        # Handle guest user access
        access_type = current_user.get('access_type', 'family')
        
        if access_type == 'family':
            # Show users in guest's assigned groups (including guest groups)
            guest_groups = current_user.get('groups', [])
            visible_users = [
                user for user in users
                if user.get('groups') and any(group in guest_groups for group in user['groups'])
                and not user.get('guest')  # Don't show other guests
            ]
        else:  # people access
            # Show specific users assigned to guest
            access_users = current_user.get('access_users', [])
            visible_users = [
                user for user in users
                if user['username'] in access_users and not user.get('guest')
            ]
    else:
        # Regular user logic
        current_user_groups = current_user.get('groups', [])
        
        # If current user has no groups, show all non-guest users
        if not current_user_groups:
            visible_users = [user for user in users if not user.get('guest')]
            
            if show_groups:
                # Get ALL groups from ALL users
                all_groups = set()
                for user in visible_users:
                    all_groups.update(user.get('groups', []))
                
                # Create groups current user appears in ALL groups
                member_groups = []
                
                for group in all_groups:
                    # Get users who belong to this group
                    group_members = [user for user in visible_users if group in user.get('groups', [])]
                    
                    # Add current user to EVERY group
                    if current_user not in group_members:
                        group_members.append(current_user)
                    
                    if group_members:
                        member_groups.append({
                            "name": group,
                            "members": group_members
                        })
        else:
            if show_groups:
                # First, get all users who should be visible (same logic as when show_groups=False)
                visible_users = [
                    user for user in users
                    if (not user.get('groups') or any(group in current_user_groups for group in user.get('groups', [])))
                    and not user.get('guest')
                ]
                
                # Now create groups users with no groups should appear in ALL groups
                member_groups = []
                
                for group in current_user_groups:
                    # Get users who belong to this specific group
                    group_members = []
                    
                    for user in visible_users:
                        user_groups = user.get('groups', [])
                        
                        # User belongs to this group if:
                        # 1. They have this group in their groups list, OR
                        # 2. They have no groups at all (appear in all groups)
                        if group in user_groups or not user_groups:
                            group_members.append(user)
                    
                    if group_members:  # Only add group if it has members
                        member_groups.append({
                            "name": group,
                            "members": group_members
                        })
                    
            else:
                # If current user has groups but does not want grouping on the dashboard
                # Show users who share groups OR have no groups
                visible_users = [
                    user for user in users
                    if (not user.get('groups') or any(group in current_user_groups for group in user.get('groups', [])))
                    and not user.get('guest')
                ]
        
        # Move current user to top
        if show_groups:
            # Find which group(s) contain the current user and move to top in each
            for group in member_groups:
                group['members'].insert(0, group['members'].pop(group['members'].index(current_user)))
        else:
            if current_user in visible_users:
                visible_users.insert(0, visible_users.pop(visible_users.index(current_user)))

    # Sort the users alphabetically by full name
    if show_groups:
        # Set sorted_users to empty, since we don't need them with the grouping
        sorted_users = []
        for group in member_groups:
            group['members'] = sorted(
                    group['members'],
                    key=lambda x: (x['username'] != current_user['username'], x['full_name'].lower())
                )
    else:
        sorted_users = sorted(
                visible_users,
                key=lambda x: (x['username'] != current_user['username'], x['full_name'].lower())
            )


    # Prepare the profile information for the current user
    profile_info = {
        'full_name': current_user.get('full_name'),
        'birthday': current_user.get('birthday'),
        'admin': current_user.get('admin'),
        'guest': is_guest,
        'avatar': current_user.get('avatar', None)
    }

    app_version = "v2.10.0"
    
    # Get assigned users if available in the current user's data
    assigned_users = current_user.get('assigned_users', None)

    # Get flash messages related to passwords
    password_messages = [msg for msg in get_flashed_messages() if 'password' in msg.lower() or 'email' in msg.lower()]

    enable_link_sharing_value = read_env_variable("ENABLE_LINK_SHARING", "true")
    enable_link_sharing = str(enable_link_sharing_value).lower() == 'true' if enable_link_sharing_value is not None else True

    # Render the dashboard page with the necessary context
    return render_template(
        'dashboard.html',
        profile_info=profile_info,
        show_groups=show_groups,
        users=sorted_users,
        groups=member_groups,
        password_messages=password_messages,
        app_version=app_version,
        assigned_users=assigned_users,
        enable_link_sharing=enable_link_sharing
    )


@app.route('/change_password', methods=['POST'])
@login_required
def change_password():
    
    current_password = request.form['current_password']
    new_password = request.form['new_password']
    confirm_password = request.form['confirm_password']

    # Hash the new password before storing it
    newhash = password_hash(new_password)

    # Read the users data from the JSON file
    users = load_users()

    # Find the current user
    current_user = next((user for user in users if user['username'] == session['username']), None)

    if not current_user:
        flash(_('User not found'), 'danger')
        return redirect(url_for('dashboard'))

    # Verify the current password
    if not verify_password(current_user['password'], current_password):
        flash(_('Current password is incorrect'), 'danger')
        return redirect(url_for('dashboard'))

    # Check if the new password and confirmation match
    if new_password != confirm_password:
        flash(_('New password and confirmation do not match'), 'danger')
        return redirect(url_for('dashboard'))

    # Update the password in the user data
    current_user['password'] = newhash

    # Save the updated user data back to the JSON file
    save_users(users)

    flash(_('Password successfully changed'), 'success')
    return redirect(url_for('dashboard'))

def find_idea_by_id(ideas, idea_id):
    # Iterate through the list of ideas
    for idea in ideas:
        # If the gift_idea_id matches, return the idea
        if idea['gift_idea_id'] == idea_id:
            return idea
    # Return None if no matching idea is found
    return None


@app.route('/mark_as_bought/<int:idea_id>', methods=['POST'])
@login_required
@guest_allowed
def mark_as_bought(idea_id):
    # Load the current gift ideas from the JSON file
    gift_ideas_data = load_gift_ideas()

    # Find the idea by its ID
    idea = find_idea_by_id(gift_ideas_data, idea_id)

    data = request.get_json()
    hide_purchaser = read_env_variable('HIDE_PURCHASER', 'false').lower() == 'true'
    bought_anonymously = True if 'anonymous' in data.keys() and data['anonymous'] else False

    if idea:
        if not idea['bought_by']:
            # Mark the idea as bought by the current user
            idea['bought_by'] = session['username']
            idea['date_bought'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')  # Record the current date and time
            idea['bought_anonymously'] = bought_anonymously
            flash(_('Marked "%(name)s" as bought!', name=idea["gift_name"]), 'success')

            # Save the updated gift ideas back to the JSON file
            save_gift_ideas(gift_ideas_data)  # Save the updated list
        else:
            # If already bought, display a warning
            if hide_purchaser or bought_anonymously:
                flash(_('"%(name)s" has already been bought by an anonymous user.', name=idea["gift_name"]), 'warning')
            else:    
                flash(_('"%(name)s" has already been bought by an anonymous user.', name=idea["gift_name"]), 'warning')
    else:
        flash(_('Idea not found'), 'danger')

    # Redirect to the user's gift ideas page
    return redirect(url_for('user_gift_ideas', selected_user_id=session['username']))


@app.route('/mark_as_not_bought/<int:idea_id>', methods=['POST'])
@login_required
@guest_allowed
def mark_as_not_bought(idea_id):
    # Load the current gift ideas from the JSON file
    gift_ideas_data = load_gift_ideas()

    # Find the idea by its ID
    idea = find_idea_by_id(gift_ideas_data, idea_id)

    if idea:
        # Check if the idea has already been bought and if the current user is the buyer
        if idea['bought_by'] == session['username']:
            # Mark the idea as not bought by setting 'bought_by' to None (or '' if preferred)
            idea['bought_by'] = None  # Using None is semantically clearer than ''
            idea.pop('date_bought', None)  # Remove the date_bought field if it exists
            flash(_('Marked "%(name)s" as not bought.', name=idea["gift_name"]), 'success')

            # Save the updated gift ideas back to the JSON file
            save_gift_ideas(gift_ideas_data)  # Save the updated list
        else:
            flash(_('You did not buy "%(name)s", so you cannot mark it as not bought.', name=idea["gift_name"]), 'danger')
    else:
        flash(_('Idea not found'), 'danger')

    return '', 204  # Return a response with HTTP status code 204 (no content)


@app.route('/bought_items')
@login_required
@guest_allowed
def bought_items():
    # Load the current gift ideas and users from the JSON files
    gift_ideas_data = load_gift_ideas()
    users = load_users()

    # Filter the gift ideas to include only the ones that are bought by the current user
    bought_items = [idea for idea in gift_ideas_data if idea['bought_by'] == session['username']]

    # Add the full name for each bought item
    for item in bought_items:
        item['recipient_name'] = get_full_name(item['user_id'])

    return render_template('bought_items.html', bought_items=bought_items)


def get_full_name(username):
    users = load_users()  # Load the users from the JSON file
    for user in users:
        if user['username'] == username:
            return user.get('full_name', username)  # Return the full name or fallback to username
    return username  # If no match found, return the username itself


@app.route('/user_gift_ideas/<path:selected_user_id>')
@login_required
@guest_allowed
def user_gift_ideas(selected_user_id):
    # Check if the selected user is the same as the connected user
    connected_user = session.get('username')
    if selected_user_id == connected_user:
        # Redirect to a different page, e.g., 'my_ideas'
        return redirect(url_for('my_ideas'))

    # Filter the gift ideas for the selected user
    gift_ideas_data = load_gift_ideas()  # Load the gift ideas from the JSON file
    user_gift_ideas = [idea for idea in gift_ideas_data if idea['user_id'] == selected_user_id]

    # Sort the gift ideas by priority, with ideas that have no priority appearing at the bottom
    user_gift_ideas.sort(key=lambda x: (x.get('priority', float('inf')), x['gift_idea_id']))

    # Check if there are no ideas and redirect to the NOIDEA page
    if not user_gift_ideas:
        flash(_('No gift ideas for this user.'), 'info')
        return redirect(url_for('noidea'))
    
    imgenabled = read_env_variable('IMGENABLED', 'true').lower() == 'true'
    hide_purchaser = read_env_variable('HIDE_PURCHASER', 'user_choice')

    # Ensure each idea has custom_fields and last_updated fields for template
    for idea in user_gift_ideas:
        if 'custom_fields' not in idea:
            idea['custom_fields'] = {}
        # Replace bought_by if bought anonymously or globally hiding purchaser, for not leaking the info, but not for items bought by current user
        if ('bought_by' in idea and
            idea['bought_by'] and 
            idea['bought_by'] != connected_user and
            (('bought_anonymously' in idea and 
                idea['bought_anonymously'] == True ) or
            hide_purchaser)):
            idea['bought_by'] = "Anonymous"

    users = load_users()
    shared_list = next((user for user in users if user['username'] == selected_user_id and user.get('shared_list')), None)
    is_shared_list_member = shared_list and connected_user in shared_list.get('list_members', [])
    # Call get_full_name function to fetch the user's full name directly in the route
    user_namels = get_full_name(selected_user_id)  # Get the full name based on the selected user ID
    return render_template('user_gift_ideas.html',
        user_gift_ideas=user_gift_ideas,
        user_namels=user_namels,
        imgenabled=imgenabled,
        hide_purchaser=hide_purchaser,
        is_shared_list_member=is_shared_list_member)


@app.route('/my_ideas')
@login_required
def my_ideas():
    # Get the connected user
    connected_user = session.get('username')
    
    # Load the gift ideas from the JSON file using load_gift_ideas()
    gift_ideas_data = load_gift_ideas()

    # Filter the gift ideas to include only the ones added by the connected user
    my_gift_ideas = [idea for idea in gift_ideas_data if idea['user_id'] == connected_user and idea.get('added_by') == connected_user]

    # Sort the gift ideas by priority, with ideas that have no priority appearing at the bottom
    my_gift_ideas.sort(key=lambda x: (x.get('priority', float('inf')), x['gift_idea_id']))

    reordering = read_env_variable('REORDERING', 'true').lower() == 'true'
    imgenabled = read_env_variable('IMGENABLED', 'true').lower() == 'true'
    # Check if there are no ideas and redirect to a different page
    if not my_gift_ideas:
        flash(_('You haven\'t added any gift ideas.'), 'info')
        return redirect(url_for('noidea'))
    # Ensure each idea has custom_fields and last_updated fields for template
    for idea in my_gift_ideas:
        if 'custom_fields' not in idea:
            idea['custom_fields'] = {}

    return render_template('my_ideas.html', my_gift_ideas=my_gift_ideas, reordering=reordering, imgenabled=imgenabled)

@app.route('/update_order', methods=['POST'])
@login_required
def update_order():
    # Get the new order data from the request
    data = request.get_json()
    new_order = data.get('order')

    # Load the gift ideas from the JSON file using load_gift_ideas()
    gift_ideas_data = load_gift_ideas()

    # Loop to update the priorities of ideas
    for idea in gift_ideas_data:
        for item in new_order:
            if int(idea['gift_idea_id']) == int(item['gift_idea_id']):
                priority = item.get('priority')
                if priority is None or priority == '':
                    # Remove the priority field completely from JSON
                    if 'priority' in idea:
                        del idea['priority']
                else:
                    idea['priority'] = priority

    # Write the updated data back to the JSON file using save_gift_ideas()
    save_gift_ideas(gift_ideas_data)

    return "Order updated successfully!"

@app.route('/noidea')
@login_required
@guest_allowed
def noidea():
    return render_template('noideas.html')


# Generate avatar
def generate_random_avatar(filename=None):
    def pick_random(enum_class):
        return random.choice(list(enum_class))

    human_eyes = [eye for eye in python_avatars.EyeType
                  if not any(w in eye.name.upper() for w in 
                             ['HEART', 'CRY', 'SIDE', 'X_DIZZY', 'STAR', 'CLOSED'])]

    age_group = random.choice(["child", "adult"])
    gender_expression = random.choice(["feminine", "masculine", "neutral"])
    facial_hair = python_avatars.FacialHairType.NONE if age_group=="child" or gender_expression=="feminine" else pick_random(python_avatars.FacialHairType)

    avatar = python_avatars.Avatar(
        style=python_avatars.AvatarStyle.CIRCLE,
        background_color=python_avatars.BackgroundColor.DEFAULT,
        accessory=python_avatars.AccessoryType.NONE,
        top=pick_random(python_avatars.HairType),
        hair_color=pick_random(python_avatars.HairColor),
        skin_color=pick_random(python_avatars.SkinColor),
        eyes=random.choice(human_eyes) if human_eyes else pick_random(python_avatars.EyeType),
        eyebrows=pick_random(python_avatars.EyebrowType),
        facial_hair=facial_hair,
        clothing=pick_random(python_avatars.ClothingType),
        clothing_color=pick_random(python_avatars.ClothingColor),
    )

    if filename is None:
        filename = f"{datetime.now().timestamp()}.svg"
    path = Path(app.config['AVATAR_DIR'], filename)
    avatar.render(path)
    return filename

# Cleanup unused avatars
def cleanup_unused_avatars(users):
    """Delete only unused SVG avatars, never delete PNGs"""
    avatar_dir = Path(app.config['AVATAR_DIR'])
    assigned_avatars = set(u.get('avatar') for u in users if u.get('avatar'))

    for file_path in avatar_dir.iterdir():
        if not file_path.is_file():
            continue

        # Skip PNGs entirely
        if file_path.suffix.lower() == '.png':
            continue

        # Only delete if not assigned to any user
        if file_path.name not in assigned_avatars:
            try:
                os.remove(file_path)
            except Exception as e:
                print(f"[cleanup_unused_avatars] Error deleting {file_path.name}: {e}")

# Generate avatar route
@app.route('/generate_avatar', methods=['GET'])
@login_required
def generate_avatar():
    username = session['username']
    avatar_dir = Path(app.config['AVATAR_DIR'])

    # Generate unique filename (timestamp + random string)
    filename = f"{datetime.now().timestamp()}.svg"
    path = avatar_dir / filename

    # Generate avatar
    generate_random_avatar(filename)

    # Cleanup unassigned avatars
    users = load_users()
    assigned_avatars = {u.get('avatar') for u in users if u.get('avatar')}

    for file_path in avatar_dir.iterdir():
        if not file_path.is_file():
            continue

        if file_path.suffix.lower() == '.png':
            continue  # never delete PNGs

        # Keep the avatar we just generated
        if file_path.name == filename:
            continue

        # Delete if not assigned
        if file_path.name not in assigned_avatars:
            try:
                file_path.unlink()
            except Exception as e:
                print(f"[generate_avatar] Error deleting {file_path.name}: {e}")

    return jsonify({"filename": filename})


# Change avatar route
@app.route('/change_avatar', methods=['POST'])
@login_required
def change_avatar():
    users = load_users()
    user = next((u for u in users if u['username'] == session['username']), None)
    if not user:
        flash(_('User not found'), 'danger')
        return redirect(url_for('login'))

    avatar = request.form.get('avatar')

    # Handle uploaded avatar
    if 'new_avatar' in request.files and request.files['new_avatar'].filename:
        file = request.files['new_avatar']
        
        # Get the original file extension from the uploaded file
        if '.' in file.filename:
            file_extension = file.filename.rsplit('.', 1)[1].lower()
        else:
            # No extension provided, default to png
            file_extension = 'png'
            file.filename = f"{file.filename}.png"
        
        # Create filename with timestamp and original extension
        filename = f"{datetime.now().timestamp()}.{file_extension}"
        
        # Try to open and process with PIL if it's a supported format
        try:
            img = Image.open(file)
            img.thumbnail((512, 512), Image.Resampling.LANCZOS)
            
            # Determine the format from the extension
            # Map common extensions to PIL format codes
            format_map = {
                'png': 'PNG',
                'jpg': 'JPEG',
                'jpeg': 'JPEG',
                'gif': 'GIF',
                'bmp': 'BMP',
                'tiff': 'TIFF',
                'tif': 'TIFF',
                'webp': 'WEBP'
            }
            
            # Get format or default to PNG
            img_format = format_map.get(file_extension, 'PNG')
            
            # Save in the original format
            img.save(Path(app.config['AVATAR_DIR'], filename), img_format)
            
        except Exception as e:
            file.seek(0)  # Reset file pointer
            file.save(Path(app.config['AVATAR_DIR'], filename))
        
        avatar = filename

    # Validate file exists
    avatar_path = Path(app.config['AVATAR_DIR'], avatar)
    if not avatar or not avatar_path.is_file():
        flash(_('Avatar file not found!'), 'danger')
        return redirect(url_for('dashboard'))

    user['avatar'] = avatar
    save_users(users)

    # Cleanup unused avatars
    cleanup_unused_avatars(users)

    return redirect(url_for('dashboard'))



@app.route('/add_user', methods=['GET', 'POST'])
@admin_required
def add_user():
    if request.method == 'POST':
        # Load the latest state from the JSON file to ensure consistency
        users = load_users()  # Using load_users function to read the users

        # Retrieve form data
        username = request.form['username']
        password = request.form['password']
        full_name = request.form['full_name']
        birthday = request.form['birthday']
        email = request.form.get('email')  # Optional field
        avatar = request.form.get('avatar')

        # If a new avatar image was uploaded, save it
        if 'new_avatar' in request.files and request.files['new_avatar'].filename == avatar:
            file = request.files['new_avatar']
            # Sanitize filename and prepend the unix epoch
            filename = str(datetime.now().timestamp()) + ".png"
            avatar = filename
            image = Image.open(file)
            image.thumbnail((512, 512), Image.Resampling.LANCZOS)
            image.save(Path(app.config['AVATAR_DIR'], filename), "PNG")
        else:
            # User has chosen a randomly generated avatar
            if avatar and not os.path.isfile(Path(app.config['AVATAR_DIR'], avatar)):
                flash(_('Generated user avatar timed out and was deleted! Try again to add the new user.'), 'error')
                return redirect(url_for('add_user'))

        # Hash the password
        hashed = password_hash(password)

        # Check for duplicate usernames
        if any(user['username'] == username for user in users):
            flash(_('Username already exists!'), 'error')
            return redirect(url_for('add_user'))

        # Create a new user object with default groups
        new_user = {
            "username": username,
            "password": hashed,
            "full_name": full_name,
            "birthday": birthday,
            "admin": False,
            "email": email if email else "",
            "avatar": avatar if avatar else "default.svg",  # Always set a default
            "groups": []  # New user starts with no groups
        }

        # Append the new user to the in-memory list
        users.append(new_user)

        # Save the updated users list back to the JSON file
        save_users(users)  # Using save_users function to write the users to file

        flash(_('User added successfully!'), 'success')
        return redirect(url_for('manage_users'))
    
    # For GET request, generate an avatar preview
    # We need a version that doesn't delete any user's avatar since no one is logged in
    filename = generate_random_avatar()
    
    return render_template('add_user.html', avatar=filename)


@app.route('/edit_idea/<int:idea_id>', methods=['GET', 'POST'])
@login_required
def edit_idea(idea_id):
    # Load the gift ideas from the JSON file
    gift_ideas_data = load_gift_ideas()
# Check if the idea was added by the current user, if it's in their list, OR if they're a member of the shared list
    users = load_users()
    
    # Find the idea by its ID
    idea = find_idea_by_id(gift_ideas_data, idea_id)

    shared_list = next((user for user in users if user['username'] == idea['user_id'] and user.get('shared_list')), None)

    if idea:
        current_user_username = session['username']  # Use 'username' from the session

        # Check if the idea was added by the current user or if it's in their list
        if idea['added_by'] == current_user_username or idea['user_id'] == current_user_username or (shared_list and current_user_username in shared_list.get('list_members', [])):
            if request.method == 'POST':

                # Update idea details with submitted form data
                idea['description'] = request.form.get('description', '')
                idea['link'] = request.form.get('link', '')
                idea['value'] = request.form.get('value', None)
                idea['image_path'] = request.form.get('image_path', '')  # Get the image path from the form

                # Check if the image path is correctly retrieved
                if idea['image_path']:
                    print(f"Image path to save: {idea['image_path']}")
                else:
                    print("No image path provided.")

                # Process custom fields (handle optional)
                custom_fields = {}
                
                # Track which existing fields should be kept
                existing_keys_to_keep = []
                
                # Get all field indices from the form
                for key in request.form.keys():
                    if key.startswith('existing_custom_key_'):
                        field_id = key.split('_')[-1]
                        existing_keys_to_keep.append(field_id)
                
                # Process only the existing fields that are still in the form
                for field_id in existing_keys_to_keep:
                    field_key = request.form.get(f'existing_custom_key_{field_id}', '').strip()
                    field_value = request.form.get(f'existing_custom_value_{field_id}', '').strip()
                    
                    if field_key:  # Only add if key exists (even if value is empty)
                        custom_fields[field_key] = field_value
                
                # Handle new custom fields
                new_field_count = 0
                for key in request.form.keys():
                    if key.startswith('new_custom_field_key_'):
                        field_num = key.split('_')[-1]
                        field_key = request.form.get(f'new_custom_field_key_{field_num}', '').strip()
                        field_value = request.form.get(f'new_custom_field_value_{field_num}', '').strip()
                        
                        if field_key:  # Only add if key exists
                            custom_fields[field_key] = field_value
                            new_field_count += 1
                
                # Update custom fields (this will remove any deleted fields)
                idea['custom_fields'] = custom_fields
                
                # Update last_updated timestamp
                idea['last_updated'] = datetime.now().isoformat()
                
                # Save the updated gift ideas data back to the JSON file
                save_gift_ideas(gift_ideas_data)

                flash(_('Idea updated successfully!'), 'success')
                return redirect(url_for('user_gift_ideas', selected_user_id=idea['user_id']))
            
            imgenabled = read_env_variable('IMGENABLED', 'true').lower() == 'true'
            if 'custom_fields' not in idea:
                idea['custom_fields'] = {}
            # Render the edit idea form with pre-filled data
            return render_template('edit_idea.html', idea=idea, imgenabled=imgenabled)
        else:
            flash(_('You are not authorized to edit this idea.'), 'danger')
    else:
        flash(_('Idea not found'), 'danger')

    return redirect(url_for('dashboard'))


# Hash the password using Argon2
def password_hash(password):
    return ph.hash(password)

# Verify the hashed password
def verify_password(hash, password):
    try:
        return ph.verify(hash, password)
    except VerifyMismatchError:
        return False



#  Secret Santa Start

_SANTA_HISTORY_KIND = 'secret_santa_history'


def is_valid_pool_name(name):
    return bool(re.match(r'^[a-zA-Z0-9_-]+$', name))


# ---- small helpers ---------------------------------------------------------

def _santa_pool_metadata(users, pool_name):
    for user in users:
        metadata = user.get('secret_santa_pool_metadata', {}).get(pool_name)
        if isinstance(metadata, dict):
            return metadata
    return {}


def _santa_read_instructions(users, pool_name):
    return str(
        _santa_pool_metadata(users, pool_name).get('instructions') or ''
    )


def _santa_pool_created_at(users, pool_name):
    return str(
        _santa_pool_metadata(users, pool_name).get('created_at') or ''
    )


def _santa_pool_names(users):
    names = set()
    for user in users:
        names.update(user.get('assigned_users', {}).keys())
    return sorted(names)


def _santa_pool_pairings(users, pool_name):
    pairings = {}
    for user in users:
        target = user.get('assigned_users', {}).get(pool_name)
        if target:
            pairings[user['username']] = target
    return pairings


def _santa_user_list(users):
    return [
        {'username': user['username'], 'name': user.get('full_name') or user['username']}
        for user in users
    ]


def _santa_split_pair(raw):
    """Split 'a->b', 'a => b', 'a:b', 'a,b', 'a;b' or 'a-b' into (a, b)."""
    if not raw:
        return None, None
    text = str(raw).strip()
    if not text:
        return None, None
    for sep in ('->', '=>', '→'):
        if sep in text:
            giver, receiver = text.split(sep, 1)
            return giver.strip(), receiver.strip()
    for sep in ('\t', ';', ',', ':', '|'):
        if sep in text:
            giver, receiver = text.split(sep, 1)
            return giver.strip(), receiver.strip()
    if '-' in text:
        giver, receiver = text.split('-', 1)
        return giver.strip(), receiver.strip()
    return None, None


def _santa_exclusion_set(participants, pairs):
    """Bidirectional (giver, receiver) set from any mix of accepted shapes."""
    pset = set(participants)
    excluded = set()
    for item in pairs or []:
        a = b = None
        if isinstance(item, dict):
            a = str(item.get('giver', '')).strip()
            b = str(item.get('receiver', '')).strip()
        elif isinstance(item, (list, tuple)):
            if len(item) >= 2:
                a, b = str(item[0]).strip(), str(item[1]).strip()
        elif isinstance(item, str):
            a, b = _santa_split_pair(item)
        if a and b and a != b and a in pset and b in pset:
            excluded.add((a, b))
            excluded.add((b, a))
    return excluded


# ---- generation ------------------------------------------------------------

def _santa_sample(participants, excluded, attempts=3000):
    receivers = participants[:]
    for attempt in range(attempts):
        random.shuffle(receivers)
        for giver, receiver in zip(participants, receivers):
            if giver == receiver or (giver, receiver) in excluded:
                break
        else:
            return dict(zip(participants, receivers))
    return None


def _santa_matching(participants, excluded):
    adjacency = {}
    for giver in participants:
        options = [r for r in participants if r != giver and (giver, r) not in excluded]
        if not options:
            return None
        random.shuffle(options)
        adjacency[giver] = options

    owner = {}

    def assign(giver, seen):
        for receiver in adjacency[giver]:
            if receiver in seen:
                continue
            seen.add(receiver)
            current = owner.get(receiver)
            if current is None or assign(current, seen):
                owner[receiver] = giver
                return True
        return False

    order = participants[:]
    random.shuffle(order)
    for giver in order:
        if not assign(giver, set()):
            return None
    return {giver: receiver for receiver, giver in owner.items()}


def _santa_find(participants, excluded):
    for person in participants:
        if not any(p != person and (person, p) not in excluded for p in participants):
            return None, _('%(name)s has no possible recipients', name=get_full_name(person))
    assignments = _santa_sample(participants, excluded)
    if assignments is None:
        assignments = _santa_matching(participants, excluded)
    if assignments is None:
        return None, _('No valid assignment exists with the current rules')
    return assignments, None


def create_secret_santa_assignments(participants, exclusions):
    """Kept for compatibility. Returns (assignments, error)."""
    participants = list(dict.fromkeys(participants))
    return _santa_find(participants, _santa_exclusion_set(participants, exclusions))


def validate_manual_assignments(participants, assignments, exclusions):
    """Return a list of human-readable problems (empty list == valid)."""
    problems = []
    pset = set(participants)
    excluded = _santa_exclusion_set(participants, exclusions)

    missing = [p for p in participants if not assignments.get(p)]
    if missing:
        problems.append(_('%(names)s have no receiver',
                          names=', '.join(get_full_name(p) for p in missing)))

    if any(assignments[p] not in pset
           for p in participants if assignments.get(p)):
        problems.append(_('Some assignments point to people who are not participating'))

    received = {}
    for giver in participants:
        receiver = assignments.get(giver)
        if receiver:
            received[receiver] = received.get(receiver, 0) + 1

    doubles = sorted(r for r, count in received.items() if count > 1)
    if doubles:
        problems.append(_('%(names)s would receive more than one gift',
                          names=', '.join(get_full_name(r) for r in doubles)))

    ungifted = [p for p in participants if not received.get(p)]
    if ungifted:
        problems.append(_('%(names)s would receive no gift',
                          names=', '.join(get_full_name(p) for p in ungifted)))

    for giver in participants:
        receiver = assignments.get(giver)
        if not receiver:
            continue
        if receiver == giver:
            problems.append(_('%(name)s cannot gift to themselves',
                              name=get_full_name(giver)))
        elif (giver, receiver) in excluded:
            problems.append(_('%(giver)s → %(receiver)s violates an exclusion',
                              giver=get_full_name(giver),
                              receiver=get_full_name(receiver)))
    return problems


# ---- previous years (uploaded files / still-existing pools) ----------------

def _santa_layer(name, pairings, created_at=None):
    return {'name': name, 'pairings': dict(pairings or {}), 'created_at': created_at}


def _santa_layer_key(layer):
    """Newest first. Unknown age is treated as the oldest (dropped first)."""
    raw = layer.get('created_at')
    if not raw:
        return datetime.min
    try:
        moment = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
    except (TypeError, ValueError):
        return datetime.min
    return moment.replace(tzinfo=None)


def _santa_generate(participants, user_pairs, layers, relax=True):
    """
    Generate while avoiding past pairings.

    `layers` is sorted newest first.  When no solution exists the OLDEST layer
    is dropped and generation retried — repeats only ever happen against the
    oldest year.  Returns (assignments, error, used_layers, ignored_layers).
    """
    participants = list(dict.fromkeys(participants))
    base = _santa_exclusion_set(participants, user_pairs)
    layers = sorted(layers, key=_santa_layer_key, reverse=True)
    ignored = []

    while True:
        combined = set(base)
        for layer in layers:
            combined |= _santa_exclusion_set(participants, list(layer['pairings'].items()))

        assignments, error = _santa_find(participants, combined)
        if assignments is not None:
            return assignments, None, list(layers), ignored
        if not layers or not relax:
            return None, error, list(layers), ignored

        ignored.append(layers.pop())      # give up on the oldest year first


def _santa_parse_history_file(storage):
    """
    Parse an uploaded history file.

    Accepts the JSON this app downloads, a plain {"giver": "receiver"} map,
    a list of pairs, or text with one `alice -> bob` line per pair.
    Returns (pairings, created_at, error).
    """
    try:
        raw = storage.read()
    except Exception:
        return {}, None, _('Could not read the uploaded file')
    if not raw:
        return {}, None, _('The uploaded file is empty')
    if len(raw) > 2 * 1024 * 1024:
        return {}, None, _('The file is too large (max 2 MB)')
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        return {}, None, _('The file must be UTF-8 encoded')

    pairings = {}
    created_at = None

    def add(giver, receiver):
        giver = str(giver or '').strip()
        receiver = str(receiver or '').strip()
        if giver and receiver and giver != receiver:
            pairings[giver] = receiver

    meta_keys = {'app', 'kind', 'pool', 'created_at', 'participants', 'instructions'}
    body = text.strip()

    if body[:1] in ('{', '['):
        try:
            data = json.loads(body)
        except ValueError:
            return {}, None, _('The file is not valid JSON')

        if isinstance(data, dict):
            created_at = data.get('created_at')
            source = data.get('pairings')
            if not isinstance(source, (dict, list)):
                source = {k: v for k, v in data.items() if k not in meta_keys}
        else:
            source = data

        if isinstance(source, dict):
            for giver, receiver in source.items():
                if isinstance(receiver, str):
                    add(giver, receiver)
        else:
            for item in source:
                if isinstance(item, dict):
                    add(item.get('giver'), item.get('receiver'))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    add(item[0], item[1])
                elif isinstance(item, str):
                    add(*_santa_split_pair(item))
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                add(*_santa_split_pair(line))

    if not pairings:
        return {}, None, _('No pairings found in the file')
    return pairings, created_at, None


# ---- form parsing ----------------------------------------------------------

def _santa_parse_exclusions(form):
    raw = form.get('all_exclusions', '') or ''
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, list):
            return parsed
    pairs = []
    for key in form.keys():
        if not key.startswith('exclusion_giver_'):
            continue
        receiver_key = 'exclusion_receiver_' + key[len('exclusion_giver_'):]
        giver = (form.get(key) or '').strip()
        receiver = (form.get(receiver_key) or '').strip()
        if giver and receiver and giver != receiver:
            pairs.append([giver, receiver])
    return pairs


def _santa_parse_manual(form):
    raw = form.get('manual_assignments', '') or ''
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): str(v).strip() for k, v in parsed.items() if str(v).strip()}


# ---- rendering -------------------------------------------------------------

def _santa_default_form():
    return {
        'pool_name': '',
        'participants': [],
        'instructions': '',
        'exclusions': [],
        'mode': 'generate',
        'relax_history': True,
        'manual_assignments': {},
    }


def _santa_render(users, form, errors=None, download_pool=None):
    pools = []
    for name in _santa_pool_names(users):
        pools.append({
            'name': name,
            'count': len(_santa_pool_pairings(users, name)),
            'created_at': _santa_pool_created_at(users, name)[:10],
        })

    return render_template(
        'secret_santa.html',
        users=users,
        users_json=_santa_user_list(users),
        existing_pools=pools,
        form=form,
        errors=errors or [],
        download_pool=download_pool,
    )


# ---- routes ----------------------------------------------------------------

@app.route('/secret_santa', methods=['GET', 'POST'])
@admin_required
@login_required
def secret_santa():
    users = load_users()
    existing_pools = _santa_pool_names(users)

    if request.method == 'POST':
        if 'pool_name_to_delete' in request.form:
            return _santa_delete_pool(users)
        return _santa_create_pool(users, existing_pools)

    download = request.args.get('download', '')
    if download not in existing_pools:
        download = ''
    return _santa_render(users, _santa_default_form(), [], download)


def _santa_delete_pool(users):
    """Delete the pool assignments and their metadata."""
    pool_name = request.form.get('pool_name_to_delete', '').strip()

    if not is_valid_pool_name(pool_name):
        flash(_('Invalid pool name'), 'danger')
        return redirect(url_for('secret_santa'))

    removed = False
    for user in users:
        if pool_name in user.get('assigned_users', {}):
            del user['assigned_users'][pool_name]
            removed = True

        metadata = user.get('secret_santa_pool_metadata', {})
        if pool_name in metadata:
            del metadata[pool_name]
            removed = True

    if not removed:
        flash(_('Pool "%(name)s" not found', name=pool_name), 'error')
        return redirect(url_for('secret_santa'))

    save_users(users)
    # data/santa_inst_<pool>.txt is intentionally kept: deleting a pool only
    # removes it from the users' view, it does not wipe anything on disk.
    flash(_('Pool "%(name)s" removed from the users\' view', name=pool_name), 'success')
    return redirect(url_for('secret_santa'))


def _santa_create_pool(users, existing_pools):
    participants = request.form.getlist('participants')

    form = {
        'pool_name': request.form.get('pool_name', '').strip(),
        'participants': participants,
        'instructions': request.form.get('instructions', ''),
        'exclusions': _santa_parse_exclusions(request.form),
        'mode': request.form.get('mode', 'generate'),
        'relax_history': request.form.get('relax_history') in ('1', 'on', 'true', 'yes'),
        'manual_assignments': _santa_parse_manual(request.form),
    }
    if form['mode'] not in ('generate', 'manual'):
        form['mode'] = 'generate'

    pool_name = form['pool_name']
    errors = []

    if not pool_name:
        errors.append(_('Pool name required'))
    elif not is_valid_pool_name(pool_name):
        errors.append(_('Invalid pool name (letters, numbers, dashes, underscores only)'))
    elif pool_name in existing_pools:
        errors.append(_('A pool named "%(name)s" already exists', name=pool_name))

    if len(participants) < 2:
        errors.append(_('Need at least 2 participants'))
    elif len(set(participants)) != len(participants):
        errors.append(_('Duplicate participants selected'))

    known = {user['username'] for user in users}
    unknown = [p for p in participants if p not in known]
    if unknown:
        errors.append(_('Unknown participants: %(names)s', names=', '.join(unknown)))

    # ---- previous years: existing pools + uploaded files -------------------
    layers = []

    for storage in request.files.getlist('history_file'):
        if not storage or not storage.filename:
            continue
        pairings, created_at, error = _santa_parse_history_file(storage)
        if error:
            errors.append(_('%(file)s: %(error)s', file=storage.filename, error=error))
            continue
        layers.append(_santa_layer(storage.filename, pairings, created_at))

    if errors:
        return _santa_render(users, form, errors)

    # ---- assignments -------------------------------------------------------
    names = {user['username']: user.get('full_name') or user['username'] for user in users}
    warnings = []
    used = []
    ignored = []

    if form['mode'] == 'manual':
        manual = {g: r for g, r in form['manual_assignments'].items()
                  if g in participants and r in participants}
        problems = validate_manual_assignments(participants, manual, form['exclusions'])
        if problems:
            return _santa_render(users, form, problems)

        assignments = manual

        # Non-blocking warning: a manual pair repeats a past year.
        for layer in layers:
            for giver, receiver in assignments.items():
                if (layer['pairings'].get(giver) == receiver
                        or layer['pairings'].get(receiver) == giver):
                    warnings.append(
                        f"{names.get(giver, giver)} ↔ {names.get(receiver, receiver)} "
                        f"({layer['name']})")
    else:
        assignments, error, used, ignored = _santa_generate(
            participants, form['exclusions'], layers, relax=form['relax_history'])

        if assignments is None:
            message = error or _('Could not create assignments')
            if layers and not form['relax_history']:
                message += ' — ' + _('tick "ignore the oldest years" to allow repeats')
            return _santa_render(users, form, [message])

    # ---- save --------------------------------------------------------------
    created_at = datetime.now().replace(microsecond=0).isoformat()

    try:
        for user in users:
            if user['username'] in assignments:
                user.setdefault('assigned_users', {})
                user['assigned_users'][pool_name] = assignments[user['username']]

                user.setdefault('secret_santa_pool_metadata', {})
                user['secret_santa_pool_metadata'][pool_name] = {
                    'created_at': created_at,
                    'instructions': form['instructions'],
                }

        save_users(users)
    except OSError as exc:
        return _santa_render(
            users, form, [_('Error saving: %(error)s', error=str(exc))]
        )

    # ---- email participants (best effort, cannot break pool creation) ------
    sent = skipped = failed = 0
    try:
        sent, skipped, failed = send_secret_santa_notifications(
            participants, pool_name, assignments
        )
    except Exception as exc:
        # Defensive: helper is designed not to raise, but never let an
        # email problem mask a successfully-created pool.
        app.logger.warning(
            "Secret Santa notification helper failed (%s).",
            type(exc).__name__,
        )

    message = _('Pool "%(name)s" created', name=pool_name)
    if form['mode'] == 'generate':
        if used:
            message += ' · ' + _('avoided: %(years)s',
                                  years=', '.join(layer['name'] for layer in used))
        if ignored:
            message += ' · ' + _('had to ignore (no other option): %(years)s',
                                  years=', '.join(layer['name'] for layer in ignored))
    if warnings:
        message += ' · ⚠️ ' + _('repeats a previous year: %(pairs)s',
                                 pairs='; '.join(warnings[:3]))
    if sent or skipped or failed:
        message += ' · ' + _(
            'emails: %(sent)s sent, %(skipped)s skipped (no address), %(failed)s failed',
            sent=sent, skipped=skipped, failed=failed,
        )
    message += ' · ' + _('download the pairing file below')
    flash(message, 'success')

    return redirect(url_for('secret_santa', download=pool_name))

@app.route('/secret_santa/export/<path:pool_name>')
@admin_required
@login_required
def secret_santa_export(pool_name):
    """Download the pairings of an existing pool as a JSON file."""
    if not is_valid_pool_name(pool_name):
        abort(404)

    users = load_users()
    pairings = _santa_pool_pairings(users, pool_name)
    if not pairings:
        flash(_('Pool "%(name)s" has no assignments to export', name=pool_name), 'danger')
        return redirect(url_for('secret_santa'))

    payload = {
        'app': 'GiftManager',
        'kind': _SANTA_HISTORY_KIND,
        'pool': pool_name,
        'created_at': _santa_pool_created_at(users, pool_name),
        'participants': sorted(pairings),
        'pairings': pairings,
        'instructions': _santa_read_instructions(users, pool_name),
    }

    response = make_response(json.dumps(payload, indent=2, ensure_ascii=False))
    response.headers['Content-Type'] = 'application/json; charset=utf-8'
    response.headers['Content-Disposition'] = (
        f'attachment; filename="secret_santa_{pool_name}.json"')
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/secret_santa_assignments', methods=['GET'])
@login_required
@guest_allowed
def secret_santa_assignments():
    current_user = session['username']

    users = load_users()

    assigned_users = {}
    for user in users:
        if user['username'] == current_user and 'assigned_users' in user:
            assigned_users = user['assigned_users']

    if not assigned_users:
        flash(_("You don't have any Secret Santa assignments yet."), "error")
        return redirect(url_for('dashboard'))

    pool_instructions = {}
    for pool_name in assigned_users.keys():
        text = _santa_read_instructions(users, pool_name)
        pool_instructions[pool_name] = text or _('No specific instructions provided.')

    return render_template('secret_santa_assignment.html',
                           assigned_users=assigned_users,
                           pool_instructions=pool_instructions)



def send_secret_santa_notifications(participants, pool_name, assignments):

    subject_template = read_env_variable(
        "SECRET_SANTA_EMAIL_SUBJECT", "Your Secret Santa assignment is ready!"
    )
    body_template = read_env_variable(
        "SECRET_SANTA_EMAIL_BODY",
        "Hi {recipient_name},\n\n"
        "You've been added to the Secret Santa pool \"{pool_name}\".\n"
        "You're buying a gift for: {giftee_name}",
    )

    sent = skipped = failed = 0

    for username in participants:
        email = get_user_email_by_username(username)
        if not email:
            skipped += 1
            continue

        giftee = assignments.get(username)
        if not giftee:
            # No assignment for this participant — nothing meaningful to send.
            skipped += 1
            continue

        recipient_full = get_full_name(username) or username
        giftee_full = get_full_name(giftee) or giftee

        try:
            subject = subject_template.format(
                pool_name=pool_name,
                recipient_name=recipient_full,
                giftee_name=giftee_full,
            )
            text = body_template.format(
                pool_name=pool_name,
                recipient_name=recipient_full,
                giftee_name=giftee_full,
            )
        except (KeyError, IndexError, ValueError) as exc:
            app.logger.warning(
                "Secret Santa email template invalid (%s); using fallback.",
                type(exc).__name__,
            )
            subject = f"Secret Santa pool '{pool_name}' is ready"
            text = (
                f"Hi {recipient_full},\n\n"
                f"You've been added to the Secret Santa pool \"{pool_name}\". "
                f"Log in to GiftManager to view your assignment."
            )

        try:
            if send_email(email, subject, text):
                sent += 1
            else:
                failed += 1
        except Exception as exc:
            app.logger.warning(
                "Secret Santa email to %s failed (%s).",
                username, type(exc).__name__,
            )
            failed += 1

    return sent, skipped, failed


@app.route('/admin')
@admin_required
def admin_dashboard():
    return render_template('admin_dashboard.html')

@app.route('/users', methods=['GET', 'POST'])
@admin_required
def manage_users():
    
    # Load ALL users (including shared lists) for processing
    all_users = load_users()
    
    # Filter only regular users for display/management
    users = [user for user in all_users if not user.get('guest', False) and not user.get('shared_list', False)]

    if request.method == 'POST':
        
        username = request.form.get('username')
        
        # Handle delete
        if 'delete_user' in request.form:
            # Remove only the regular user from both arrays
            all_users = [user for user in all_users if user['username'] != username]
            
            # Remove user from list_members in shared lists
            for user_obj in all_users:
                if user_obj.get('shared_list') and 'list_members' in user_obj:
                    if username in user_obj['list_members']:
                        user_obj['list_members'].remove(username)
            
            flash(_('User deleted successfully!'), 'success')

        # Handle toggle admin
        elif 'toggle_admin' in request.form:
            for user in users:
                if user['username'] == username:
                    user['admin'] = bool(int(request.form['toggle_admin']))
                    # Also update in all_users to maintain consistency
                    for u in all_users:
                        if u['username'] == username and not u.get('shared_list'):
                            u['admin'] = bool(int(request.form['toggle_admin']))
                    flash(_('Admin status updated successfully!'), 'success')
                    break

        # Handle user details update
        else:
            updated_name = request.form.get('name')
            updated_email = request.form.get('email')
            updated_password = request.form.get('password')
            updated_avatar = request.form.get('avatar')
            
            
            # Check if a new avatar file was uploaded
            new_avatar_file = request.files.get('new_avatar')
            
            
            if new_avatar_file and new_avatar_file.filename:
                # A new file was uploaded
                try:
                    # Sanitize filename and prepend timestamp
                    filename = f"{int(datetime.now().timestamp())}.png"
                    updated_avatar = filename
                    
                    
                    # Process and save the image
                    image = Image.open(new_avatar_file)
                    image.thumbnail((512, 512), Image.Resampling.LANCZOS)
                    image.save(Path(app.config['AVATAR_DIR'], filename), "PNG")
                    
                    flash(_('Avatar uploaded successfully!'), 'success')
                except Exception as e:
                    flash(_('Error uploading avatar: %(error)s', error=str(e)), 'error')
                    return redirect(url_for('manage_users'))
            else:
                # No new file uploaded, but check if we're using a generated avatar
                original_avatar = None
                for user in users:
                    if user['username'] == username:
                        original_avatar = user.get('avatar', 'avatar1.png')
                        break
                                
                # If avatar changed from original, check if the new one exists
                if updated_avatar and updated_avatar != original_avatar:
                    avatar_path = Path(app.config['AVATAR_DIR'], updated_avatar)
                    file_exists = os.path.isfile(avatar_path)
                    
                    if not file_exists:
                        flash(_('Generated avatar timed out and was deleted! Please generate a new one.'), 'error')
                        return redirect(url_for('manage_users'))

            # Update user details
            for user in users:
                if user['username'] == username:
                    
                    user['full_name'] = updated_name
                    user['email'] = updated_email if updated_email else user.get('email', 'N/A')
                    user['avatar'] = updated_avatar if updated_avatar else user.get('avatar', 'avatar1.png')
                    if updated_password:
                        user['password'] = ph.hash(updated_password)
                    
                    
                    # Also update in all_users
                    for u in all_users:
                        if u['username'] == username and not u.get('shared_list'):
                            u.update(user)
                    
                    flash(_('User updated successfully!'), 'success')
                    break
            

        # Save ALL users (including shared lists) back to the file
        save_users(all_users)
        
        # Reload for display
        all_users = load_users()
        users = [user for user in all_users if not user.get('guest', False) and not user.get('shared_list', False)]

    # Transform users into tuples for the template
    users_data = [
        (
            user['username'], 
            user['full_name'], 
            user.get('email', 'N/A'),
            user.get('avatar', 'avatar1.png'),
            user.get('admin', 'N/A')
        )
        for user in users
    ]

    DEFAULT_AVATAR = "avatar1.png"
    fixed_users = []

    for user in users_data:
        user = list(user)          # convert tuple → list if needed
        if not user[3]:            # None, "", False
            user[3] = DEFAULT_AVATAR
        fixed_users.append(user)
    


    return render_template('manage_users.html', users=fixed_users)

@app.route('/edit_email_settings', methods=['GET', 'POST'])
@admin_required
def edit_email_settings():
    csrf_token = session.get('email_settings_csrf_token')

    if request.method == 'POST':
        submitted_token = request.form.get('csrf_token', '')
        # Bytes also let malformed Unicode submissions fail validation normally.
        if not isinstance(csrf_token, str) or not csrf_token or not secrets.compare_digest(
            csrf_token.encode('utf-8'), submitted_token.encode('utf-8')
        ):
            abort(400, description="Reload Email Settings and try again.")

        action = request.form.get('action', 'save')

        if action == 'save':
            system_email = request.form.get('SYSTEM_EMAIL', '').strip()
            deleted_subject = (
                request.form.get('DELETED_IDEA_EMAIL_SUBJECT', '').strip()
                or read_env_variable("DELETED_IDEA_EMAIL_SUBJECT", "")
            )
            deleted_body = (
                request.form.get('DELETED_IDEA_EMAIL_BODY', '').strip()
                or read_env_variable("DELETED_IDEA_EMAIL_BODY", "")
            )

            santa_subject = (
                request.form.get('SECRET_SANTA_EMAIL_SUBJECT', '').strip()
                or read_env_variable("SECRET_SANTA_EMAIL_SUBJECT", "")
            )
            santa_body = (
                request.form.get('SECRET_SANTA_EMAIL_BODY', '').strip()
                or read_env_variable("SECRET_SANTA_EMAIL_BODY", "")
            )

            # Only {pool_name}, {recipient_name} and {giftee_name} are allowed
            # in the Secret Santa body.
            try:
                for _lit, field, _spec, _conv in string.Formatter().parse(santa_body):
                    if field and field not in ('pool_name', 'recipient_name', 'giftee_name'):
                        flash(
                            _(
                                "The Secret Santa email body may only use the "
                                "{pool_name}, {recipient_name} and {giftee_name} placeholders."
                            ),
                            "danger",
                        )
                        return redirect(url_for('edit_email_settings'))
            except ValueError:
                flash(
                    _("The Secret Santa email body has malformed braces."),
                    "danger",
                )
                return redirect(url_for('edit_email_settings'))

            try:
                if system_email:
                    save_setting("SYSTEM_EMAIL", system_email)
                save_setting("DELETED_IDEA_EMAIL_SUBJECT", deleted_subject)
                save_setting("DELETED_IDEA_EMAIL_BODY", deleted_body)
                save_setting("SECRET_SANTA_EMAIL_SUBJECT", santa_subject)
                save_setting("SECRET_SANTA_EMAIL_BODY", santa_body)
                flash(_("Email settings updated successfully!"), "success")
            except Exception as error:
                app.logger.warning(
                    "Email settings save failed (%s).", type(error).__name__
                )
                flash(
                    _("Email settings could not be saved. Check the server logs and try again."),
                    "danger",
                )
            return redirect(url_for('edit_email_settings'))

        if action != 'test':
            abort(400, description="Unknown email settings action.")

        test_recipient = request.form.get('test_recipient', '').strip()
        if not test_recipient:
            flash(_("Please enter a recipient address for the test email."), "warning")
            return redirect(url_for('edit_email_settings'))

        try:
            sent = send_email(
                recipient=test_recipient,
                subject="GiftManager Email Test",
                text="This is a test email from GiftManager. If you received this, your email configuration is working correctly."
            )
            if sent:
                flash(_("Test email accepted by server! Check %(recipient)s's inbox.", recipient=test_recipient), "success")
            else:
                flash(_("Email provider did not accept the message. Check the server's email settings."), "danger")
        except ValueError as error:
            app.logger.warning("UI email test failed (%s).", type(error).__name__)
            flash(_("Email configuration is invalid. Check the sender, recipient and server email settings."), "danger")
        except Exception as error:
            # Provider errors can contain credentials or message contents.
            app.logger.warning("UI email test failed (%s).", type(error).__name__)
            flash(_("Email delivery failed (%(error_type)s). Check server logs for details.", error_type=type(error).__name__), "danger")
        return redirect(url_for('edit_email_settings'))

    if not isinstance(csrf_token, str) or not csrf_token:
        csrf_token = secrets.token_urlsafe(32)
        session['email_settings_csrf_token'] = csrf_token

    current_settings = {
        'SYSTEM_EMAIL': read_env_variable("SYSTEM_EMAIL", ""),
        'DELETED_IDEA_EMAIL_SUBJECT': read_env_variable(
            "DELETED_IDEA_EMAIL_SUBJECT", ""
        ),
        'DELETED_IDEA_EMAIL_BODY': read_env_variable(
            "DELETED_IDEA_EMAIL_BODY", ""
        ),
        'SECRET_SANTA_EMAIL_SUBJECT': read_env_variable(
            "SECRET_SANTA_EMAIL_SUBJECT", ""
        ),
        'SECRET_SANTA_EMAIL_BODY': read_env_variable(
            "SECRET_SANTA_EMAIL_BODY", ""
        ),
    }
    return render_template(
        'edit_email_settings.html',
        settings=current_settings,
        csrf_token=csrf_token,
    )

@app.route('/edit_login_message', methods=['GET', 'POST'])
@admin_required
def edit_login_message():
    if request.method == 'POST':
        new_message = request.form.get('login_message', '').strip()
        if new_message:
            try:
                save_setting("LOGIN_PAGE_MESSAGE", new_message)
                flash(_("Login message updated successfully!"), "success")
            except Exception as e:
                flash(_("Error updating login message: %(error)s", error=str(e)), "danger")
        else:
            flash(_("Message cannot be empty."), "danger")
        return redirect(url_for('edit_login_message'))

    current_message = read_env_variable("LOGIN_PAGE_MESSAGE") or "No account? Contact a family member to create an account."
    return render_template('edit_login_message.html', current_message=current_message)

def delete_old_gift_ideas():

    # Read the number of days from the environment variable
    threshold_days = int(read_env_variable("DELETE_DAYS", "30") or 30)

    # Calculate the threshold time
    threshold_time = datetime.now() - timedelta(days=threshold_days)

    try:
        # Load gift ideas using the helper function
        gift_ideas_data = load_gift_ideas()

        # Prepare a list to hold the updated gift ideas
        updated_gift_ideas = []
        removed_count = 0

        # Loop through each gift idea and check if it should be removed
        for idea in gift_ideas_data:
            if 'date_bought' in idea:
                date_bought = datetime.strptime(idea['date_bought'], '%Y-%m-%d %H:%M:%S')

                # If the gift idea's date_bought is older than the threshold, remove it
                if date_bought < threshold_time:
                    removed_count += 1
                    continue  # Skip this gift idea

            # Otherwise, keep this gift idea
            updated_gift_ideas.append(idea)

        # Save the updated list of gift ideas using the helper function
        save_gift_ideas(updated_gift_ideas)

        # Record the last execution time
        last_execution_time = datetime.now().isoformat()
        with open('last_execution_time.txt', 'w') as time_file:
            time_file.write(last_execution_time)

        # Return the number of removed ideas
        return removed_count

    except Exception as e:
        print(f"Error: {e}")
        return 0  # Return 0 if an error occurs

@app.route('/delete_old_gift_ideas', methods=['GET', 'POST'])
@admin_required
def delete_old_gift_ideas_page():
    current_days = read_env_variable("DELETE_DAYS", "30") or 30
    if request.method == 'POST':
        try:
            # Delete old gift ideas and get the count of deleted rows
            deleted_count = delete_old_gift_ideas()

            # Flash success message with the number of deleted rows
            flash(_("{count} gift ideas older than the threshold have been successfully deleted.", count=deleted_count), "success")

            # Render the result to the template
            return render_template('delete_old_gift_ideas.html', deleted_count=deleted_count)

        except Exception as e:
            flash(_("Error deleting old gift ideas: %(error)s", error=str(e)), "danger")
            return render_template('delete_old_gift_ideas.html', deleted_count=0, error_message=str(e))

    # GET request: Just display the page
    return render_template('delete_old_gift_ideas.html', deleted_count=0, current_days=current_days)


@app.route('/change_delete_days', methods=['GET', 'POST'])
@admin_required
def change_delete_days():
    if request.method == 'POST':
        # Get the new days value from the form
        new_days = request.form.get('days')

        if new_days:
            try:
                new_days = int(new_days)

                # Update the .env file with the new value
                save_setting("DELETE_DAYS", str(new_days))  # Update the DELETE_DAYS value

                flash(_("The number of days to delete old gift ideas has been updated to %(days)s.", days=new_days), "success")
                return redirect(url_for('change_delete_days'))

            except ValueError:
                flash(_("Invalid number of days entered. Please enter a valid number."), "danger")
        else:
            flash(_("Please provide a value for the number of days."), "danger")

    # Get the current value of the DELETE_OLD_GIFTS_DAYS from the .env file
    current_days = read_env_variable("DELETE_DAYS", "30") or 30
    return render_template('delete_old_gift_ideas.html', current_days=current_days)

@app.route('/setupadmin', methods=['GET', 'POST'])
def setup():
    """Handles the creation of an admin user when no users exist in the system."""

    # Check if users.json already exists and contains users
    users_data = load_users()
    if users_data:  # If there are any users in the file
        flash(_('Users are already configured. Setup page is unavailable.'), 'info')
        return redirect(url_for('login'))  # Redirect to the login page or another appropriate route

    if request.method == 'POST':
        # Gather form data
        admin_username = request.form.get('admin_username')
        admin_password = request.form.get('admin_password')
        admin_email = request.form.get('admin_email')
        full_name = request.form.get('full_name')
        birthday = request.form.get('birthday')

        # Hash the admin password
        admin_password_hash = ph.hash(admin_password)

        # Create the admin user dictionary
        admin_user = {
            "username": admin_username,
            "password": admin_password_hash,
            "email": admin_email,
            "full_name": full_name,
            "birthday": birthday,
            "avatar": "icons/avatar1.png",
            "admin": True
        }

        # Append the admin user to the existing list of users
        users_data.append(admin_user)

        # Save the updated users list
        save_users(users_data)

        flash(_('Admin account created successfully. Please configure the environment variables.'), 'success')
        return redirect(url_for('login'))

    return render_template('setupadmin.html')


@app.route('/setup_oidc', methods=['GET', 'POST'])
@admin_required
def setup_oidc():
    if request.method == 'POST':
        # Collect form data and validate required fields
        oidc_env_variables = {
            "OIDC_SERVER_METADATA_URL": request.form.get("OIDC_SERVER_METADATA_URL", '').strip(),
            "OIDC_LOGOUT_URL": request.form.get("OIDC_LOGOUT_URL", '').strip(),
            "PRIMARY_OIDC_FIELD": request.form.get("PRIMARY_OIDC_FIELD", 'email').strip(),
            "SECONDARY_OIDC_FIELD": request.form.get("SECONDARY_OIDC_FIELD", 'preferred_username').strip(),
            "PRIMARY_DB_FIELD": request.form.get("PRIMARY_DB_FIELD", 'email').strip(),
            "SECONDARY_DB_FIELD": request.form.get("SECONDARY_DB_FIELD", 'username').strip(),
            "ENABLE_AUTO_REGISTRATION": request.form.get("ENABLE_AUTO_REGISTRATION", 'false').strip(),
            "ENABLE_DEFAULT_LOGIN": request.form.get("ENABLE_DEFAULT_LOGIN", 'true').strip(),
        }

        # Check for missing fields — secrets OK if already in environment
        missing_fields = [
            key for key, value in oidc_env_variables.items()
            if not value and not (key in _SECRET_KEYS and os.environ.get(key))
        ]
        if missing_fields:
            flash(_("Missing required fields: %(fields)s", fields=', '.join(missing_fields)), 'danger')
            return render_template('setup_oidc.html', current_values=oidc_env_variables)

        try:
            for key, value in oidc_env_variables.items():
                if key in _SECRET_KEYS:
                    if value:
                        os.environ[key] = value  # in-process only — set permanently in your env
                else:
                    save_setting(key, value)

            flash(_('OIDC settings saved successfully!'), 'success')
            return redirect(url_for('setup_oidc'))
        except Exception as e:
            flash(_("Error saving OIDC settings: %(error)s", error=str(e)), "danger")
            return render_template('setup_oidc.html', current_values=oidc_env_variables)

    current_values = {
        "OIDC_SERVER_METADATA_URL": read_env_variable("OIDC_SERVER_METADATA_URL", ""),
        "OIDC_LOGOUT_URL": read_env_variable("OIDC_LOGOUT_URL", ""),
        "PRIMARY_OIDC_FIELD": read_env_variable("PRIMARY_OIDC_FIELD", "email"),
        "SECONDARY_OIDC_FIELD": read_env_variable("SECONDARY_OIDC_FIELD", "preferred_username"),
        "PRIMARY_DB_FIELD": read_env_variable("PRIMARY_DB_FIELD", "email"),
        "SECONDARY_DB_FIELD": read_env_variable("SECONDARY_DB_FIELD", "username"),
        "ENABLE_AUTO_REGISTRATION": read_env_variable("ENABLE_AUTO_REGISTRATION", "false"),
        "ENABLE_DEFAULT_LOGIN": read_env_variable("ENABLE_DEFAULT_LOGIN", "true"),
    }

    return render_template('setup_oidc.html', current_values=current_values)

# Families 
# Start
@app.route('/families', methods=['GET', 'POST'])
@admin_required
def manage_groups():
    # Load user data using the helper function
    users = load_users()

    # Extract existing groups from the users
    groups = get_visible_groups(users)

    if request.method == 'POST':
        # Handle adding a new group
        new_group_name = request.form.get('new_group_name')
        assigned_users = request.form.getlist('assigned_users')

        if new_group_name:
            for user in users:
                # Add the new group to selected users
                if user['username'] in assigned_users:
                    if 'groups' not in user:
                        user['groups'] = []
                    if new_group_name not in user['groups']:
                        user['groups'].append(new_group_name)

            # Save updated user data after adding the group using the helper function
            save_users(users)

            flash(_('New group added successfully!'), 'success')
            return redirect(url_for('manage_groups'))

    return render_template('manage_groups.html', users=users, groups=groups)


@app.route('/update_group_assignments', methods=['POST'])
@admin_required
def update_group_assignments():
    # Load user data using the helper function
    users = load_users()

    # Extract existing groups from the users
    groups = sorted(set(group for user in users for group in user.get('groups', [])))

    # Handle group assignments (checkboxes)
    for user in users:
        user_groups = []
        for group in groups:
            checkbox_name = f"{user['username']}[{group}]"
            if request.form.get(checkbox_name):
                user_groups.append(group)
        user['groups'] = user_groups

    # Save updated user data after assignments using the helper function
    save_users(users)

    flash(_('Group assignments updated successfully!'), 'success')
    return redirect(url_for('manage_groups'))

# Families 
# End
@app.route('/setup_advanced', methods=['GET'])
@admin_required
def setup_advanced():
    hide_purchaser = read_env_variable("HIDE_PURCHASER", "user_choice")
    current_reorder = read_env_variable("REORDERING")
    images = read_env_variable("IMGENABLED")
    current_currency_symbol = get_currency_symbol()
    current_currency_position = get_currency_position()
    enable_self_registration = read_env_variable("ENABLE_SELF_REGISTRATION", "false").lower() == 'true'
    enable_link_sharing = read_env_variable("ENABLE_LINK_SHARING", "true").lower() == 'true'
    joining_code = read_env_variable("JOINING_CODE", "")
    
    return render_template('advanced.html',
                         hide_purchaser=hide_purchaser,
                         current_reorder=current_reorder,
                         images=images,
                         current_currency_symbol=current_currency_symbol,
                         current_currency_position=current_currency_position,
                         enable_self_registration=enable_self_registration,
                         joining_code=joining_code,
                         enable_link_sharing=enable_link_sharing, 
                         available_languages=SUPPORTED_LANGUAGES,
                         current_language=read_env_variable("LANGUAGE", "en"))

# Route to update HIDE_PURCHASER (POST request)
@app.route('/hide_purchaser', methods=['POST'])
@admin_required
def update_hide_purchaser():
    hide_purchaser_value = request.form.get('hide_purchaser', 'user_choice').strip()
    
    # Validate the input is one of our allowed values
    allowed_values = ['global', 'disabled', 'user_choice']
    if hide_purchaser_value not in allowed_values:
        hide_purchaser_value = 'user_choice'  # Default fallback
    
    save_setting("HIDE_PURCHASER", hide_purchaser_value)
    return redirect(url_for('setup_advanced'))


# Route to update REORDERING (POST request)
@app.route('/update_reordering', methods=['POST'])
@admin_required
def update_reordering():
    reordering = request.form.get('reordering', 'true').strip()
    save_setting("REORDERING", reordering)
    return redirect(url_for('setup_advanced'))

# Route to update IMGENABLED (POST request)
@app.route('/update_images', methods=['POST'])
@admin_required
def update_images():
    images = request.form.get('images', 'true').strip()
    save_setting("IMGENABLED", images)
    return redirect(url_for('setup_advanced'))

@app.route('/rundl')
def run_script():
    try:
        # Call the function and get the number of removed gift ideas
        removed_count = delete_old_gift_ideas()

        # Prepare the output message
        script_output = f"Successfully removed {removed_count} gift ideas."

        # Return the output to the user
        return render_template('script_output.html', script_output=script_output)

    except Exception as e:
        error_message = f"Error occurred while running delete_old_gift_ideas: {e}\n\n"
        return render_template('script_output.html', script_output=error_message)
    


def fetch_og_image(url):
    try:
        response = requests.get(url, verify=False)
        response.raise_for_status()  # Raise an error for bad status codes
        soup = BeautifulSoup(response.text, 'html.parser')

        # Try to get the og:image tag
        og_image = soup.find('meta', property='og:image')
        if og_image:
            image_url = og_image.get('content')
            # Convert relative URL to absolute URL if necessary
            if not image_url.startswith('http'):
                image_url = urljoin(url, image_url)
            return image_url

        # Fallback to twitter:image if og:image is not found
        twitter_image = soup.find('meta', attrs={'name': 'twitter:image'})
        if twitter_image:
            image_url = twitter_image.get('content')
            if not image_url.startswith('http'):
                image_url = urljoin(url, image_url)
            return image_url

        # Fallback to image_src if og:image and twitter:image are not found
        image_src = soup.find('link', rel='image_src')
        if image_src:
            image_url = image_src.get('href')
            if not image_url.startswith('http'):
                image_url = urljoin(url, image_url)
            return image_url

        return None  # No image found
    except Exception as e:
        print(f"Error fetching OG image: {e}")
        return None

@app.route('/fetch_og_image', methods=['GET'])
def get_og_image():
    url = request.args.get('url')
    if not url:
        return jsonify({"error": "URL parameter is required"}), 400

    og_image_url = fetch_og_image(url)
    if og_image_url:
        return jsonify({"og_image_url": og_image_url})
    else:
        return jsonify({"error": "No OG image found"}), 404    

@app.route('/manage_guest_users', methods=['GET', 'POST'])
@admin_required
def manage_guest_users():
    users = load_users()
    
    if request.method == 'POST':
        display_name = request.form.get('display_name')
        password = request.form.get('password')
        access_type = request.form.get('access_type', 'family')
        
        # Generate guest username
        base_username = "guest_" + display_name.lower().replace(' ', '_').replace("'", "")
        username = base_username
        counter = 1
        
        # Ensure unique username
        while any(user['username'] == username for user in users):
            username = f"{base_username}_{counter}"
            counter += 1
        
        # Create guest user
        new_guest = {
            "username": username,
            "password": password_hash(password),
            "full_name": display_name,
            "admin": False,
            "guest": True,
            "access_type": access_type,
            "groups": [],
            "access_users": []
        }
        
        # Set access based on type
        if access_type == 'family':
            new_guest['groups'] = request.form.getlist('access_groups')
        else:  # people access
            new_guest['access_users'] = request.form.getlist('access_users')
        
        users.append(new_guest)
        save_users(users)
        flash(_('Guest user created successfully!'), 'success')
        return redirect(url_for('manage_guest_users'))
    
    # Get all available groups and users for the form
    all_groups = sorted(set(
        group for user in users 
        for group in user.get('groups', [])
    ))
    
    # Get non-guest users for people access
    all_users = [user for user in users if not user.get('guest')]
    
    # Get existing guest users
    guest_users = [user for user in users if user.get('guest')]
    
    return render_template('manage_guest_users.html', 
                         guest_users=guest_users,
                         all_groups=all_groups,
                         all_users=all_users)


@app.route('/delete_guest_user/<path:username>', methods=['POST'])
@admin_required
def delete_guest_user(username):
    users = load_users()
    gift_ideas_data = load_gift_ideas()
    
    # Find the guest user before deleting to get their details
    guest_user = next((user for user in users if user['username'] == username), None)
    
    if guest_user:
        # 1. Remove the guest user
        users = [user for user in users if user['username'] != username]
        
        # 2. Delete entirely the gift ideas that were bought by this guest
        updated_gift_ideas = []
        deleted_count = 0
        
        for idea in gift_ideas_data:
            if idea.get('bought_by') == username:
                # Skip adding this idea to the updated list (effectively deleting it)
                deleted_count += 1
                continue
            updated_gift_ideas.append(idea)
        
        # Save both updated datasets
        save_users(users)
        save_gift_ideas(updated_gift_ideas)
        
        flash(_('Guest user %(username)s deleted successfully! %(count)s purchased gift ideas deleted.', username=username, count=deleted_count), 'success')
    else:
        flash(_('Guest user not found.'), 'danger')
    
    return redirect(url_for('manage_guest_users'))


@app.route('/guest_login', methods=['POST'])
def guest_login():
    password = request.form['password']
    
    users = load_users()
    
    # Look for a guest user with matching password
    for user in users:
        if user.get('guest') and verify_password(user['password'], password):
            session['username'] = user['username']
            flash(_('Guest login successful!'), 'login_success')
            return redirect(url_for('dashboard'))
    
    flash(_('Invalid guest password'), 'login_error')
    return redirect(url_for('login'))

def get_visible_groups(users):
    """Get all groups except guest private families"""
    all_groups = set()
    for user in users:
        for group in user.get('groups', []):
            # Exclude guest private families (they start with 'guest_')
            if not group.startswith('guest_'):
                all_groups.add(group)
    return sorted(all_groups)

@app.route('/update_currency_settings', methods=['POST'])
@admin_required
def update_currency_settings():
    symbol = request.form.get('currency_symbol', '$')
    position = request.form.get('currency_position', 'before')
    
    save_setting("CURRENCY_SYMBOL", symbol)
    save_setting("CURRENCY_POSITION", position)
    
    flash(_('Currency settings updated! Please restart to see changes'), 'success')
    return redirect(url_for('setup_advanced'))

@app.route('/update_self_registration_settings', methods=['POST'])
@admin_required
def update_self_registration_settings():
    """Update self-registration settings"""
    enable_self_registration = request.form.get('enable_self_registration', 'false')
    joining_code = request.form.get('joining_code', '')
    
    save_setting("ENABLE_SELF_REGISTRATION", enable_self_registration)
    save_setting("JOINING_CODE", joining_code)
    
    flash(_('Self-registration settings updated successfully!'), 'success')
    return redirect(url_for('setup_advanced'))

@app.route('/manage_shared_lists', methods=['GET', 'POST'])
@login_required
def manage_shared_lists():
    users = load_users()
    
    if request.method == 'POST':
        # Handle creating new shared list
        list_name = request.form['list_name']
        members = request.form.getlist('members')
        avatar = request.form.get('avatar', 'icons/avatar1.png')  # Default to avatar1
        

        sanitized_name = list_name.lower().replace(' ', '_')
        # Remove characters that break URLs without using re
        problematic_chars = ['/', '\\', '?', '#', '&', '=', '+']
        for char in problematic_chars:
            sanitized_name = sanitized_name.replace(char, '')
        # Generate unique username for shared list
        base_username = f"shared_{sanitized_name}"
        username = base_username
        counter = 1
        
        while any(user['username'] == username for user in users):
            username = f"{base_username}_{counter}"
            counter += 1
        
        # Create shared list user
        shared_list_user = {
            "username": username,
            "full_name": list_name,
            "admin": False,
            "guest": False,
            "shared_list": True,
            "list_owner": session['username'],
            "list_members": members + [session['username']],  # Include creator
            "avatar": avatar  # Add the selected avatar
        }
        
        users.append(shared_list_user)
        save_users(users)
        flash(_('Shared list "%(name)s" created successfully!', name=list_name), 'success')
        return redirect(url_for('manage_shared_lists'))
    
    # Get available users for creating new lists
    current_user_data = next((user for user in users if user["username"] == session['username']), None)
    current_user_groups = current_user_data.get("groups", [])
    
    if not current_user_groups:
        available_users = [user for user in users if not user.get('guest') and not user.get('shared_list')]
    else:
        available_users = [
            user for user in users 
            if (not user.get("groups") or any(group in current_user_groups for group in user.get("groups", [])))
            and not user.get('guest') and not user.get('shared_list')
        ]
    
    # Get existing shared lists for management
    shared_lists = [
        user for user in users 
        if user.get('shared_list') and session['username'] in user.get('list_members', [])
    ]
    
    return render_template('manage_shared_lists.html', 
                         available_users=available_users, 
                         shared_lists=shared_lists)

# Keep the delete route separate
@app.route('/delete_shared_list/<path:list_username>', methods=['POST'])
@login_required
def delete_shared_list(list_username):
    users = load_users()
    gift_ideas = load_gift_ideas()
    
    # Find the shared list
    shared_list = next((user for user in users if user['username'] == list_username), None)
    
    if not shared_list:
        flash(_('Shared list not found.'), 'danger')
        return redirect(url_for('manage_shared_lists'))
    
    # Check if current user is the owner
    if shared_list.get('list_owner') != session['username']:
        flash(_('Only the list owner can delete this shared list.'), 'danger')
        return redirect(url_for('manage_shared_lists'))
    
    # Remove shared list user
    users = [user for user in users if user['username'] != list_username]
    save_users(users)
    
    # Remove all ideas associated with this shared list
    updated_gift_ideas = [idea for idea in gift_ideas if idea['user_id'] != list_username]
    save_gift_ideas(updated_gift_ideas)
    
    flash(_('Shared list "%(name)s" deleted successfully!', name=shared_list['full_name']), 'success')
    return redirect(url_for('manage_shared_lists'))

@app.route('/edit_shared_list_members/<path:list_username>', methods=['POST'])
@login_required
def edit_shared_list_members(list_username):
    users = load_users()
    
    # Find the shared list
    shared_list = next((user for user in users if user['username'] == list_username), None)
    
    if not shared_list:
        flash(_('Shared list not found.'), 'danger')
        return redirect(url_for('manage_shared_lists'))
    
    # Check if current user is the owner
    if shared_list.get('list_owner') != session['username']:
        flash(_('Only the list owner can edit members.'), 'danger')
        return redirect(url_for('manage_shared_lists'))
    
    # Get selected members and always include the owner
    new_members = request.form.getlist('members')
    if session['username'] not in new_members:
        new_members.append(session['username'])
    
    # Update the shared list members
    shared_list['list_members'] = new_members
    save_users(users)
    
    flash(_('Members updated for "%(name)s"!', name=shared_list["full_name"]), 'success')
    return redirect(url_for('manage_shared_lists'))


@app.route('/update_link_sharing', methods=['POST'])
@admin_required
def update_link_sharing():
    """Update global link sharing setting"""
    enable_link_sharing = request.form.get('enable_link_sharing', 'false').lower() == 'true'
    
    save_setting("ENABLE_LINK_SHARING", str(enable_link_sharing).lower())
    
    flash(_('Link sharing settings updated!'), 'success')
    return redirect(url_for('setup_advanced'))


def generate_share_token():
    return secrets.token_urlsafe(16)

@app.route('/manage_sharing', methods=['GET', 'POST'])
@login_required
def manage_sharing():

    if not read_env_variable('ENABLE_LINK_SHARING', 'true').lower() == 'true':
        flash(_('Link sharing feature is currently disabled by administrator.'), 'danger')
        return redirect(url_for('dashboard'))


    users = load_users()
    current_user = next((user for user in users if user['username'] == session['username']), None)
    
    if not current_user:
        flash(_('User not found'), 'danger')
        return redirect(url_for('dashboard'))
    
    # Get the target entity (user or shared list) for which we're managing sharing
    target_username = request.args.get('for', session['username'])
    target_entity = next((user for user in users if user['username'] == target_username), None)
    
    if not target_entity:
        flash(_('Target not found'), 'danger')
        return redirect(url_for('dashboard'))
    
    # Check permissions
    if target_entity.get('shared_list'):
        # For shared lists, check if current user is a member
        if session['username'] not in target_entity.get('list_members', []):
            flash(_('You are not a member of this shared list'), 'danger')
            return redirect(url_for('dashboard'))
    else:
        # For individual users, only the user themselves can manage sharing
        if target_username != session['username']:
            flash(_('You can only manage your own sharing settings'), 'danger')
            return redirect(url_for('dashboard'))
    
    # Initialize sharing structure if it doesn't exist
    if 'sharing' not in target_entity:
        target_entity['sharing'] = {'public_links': []}
    
    if request.method == 'POST':
        # Create new share link
        if 'create_link' in request.form:
            link_name = request.form.get('link_name', 'My Gift List')
            days_valid = int(request.form.get('days_valid', 30))
            allow_purchases = request.form.get('allow_purchases', 'false') == 'true'
            
            new_link = {
                'token': generate_share_token(),
                'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'expires_at': (datetime.now() + timedelta(days=days_valid)).strftime('%Y-%m-%d %H:%M:%S'),
                'is_active': True,
                'name': link_name,
                'created_by': session['username'],
                'allow_purchases': allow_purchases,  # New field
                'visitor_purchases': []  # Track visitor purchases
            }
            
            target_entity['sharing']['public_links'].append(new_link)
            save_users(users)
            flash(_('New share link created!'), 'success')
        
        # Toggle link status
        elif 'toggle_link' in request.form:
            token = request.form['token']
            for link in target_entity['sharing']['public_links']:
                if link['token'] == token:
                    link['is_active'] = not link['is_active']
                    save_users(users)
                    status = "activated" if link['is_active'] else "deactivated"
                    flash(_('Share link %(status)s!', status=status), 'success')
                    break
        
        # Extend expiration date
        elif 'extend_link' in request.form:
            token = request.form['token']
            additional_days = int(request.form.get('additional_days', 30))
            
            for link in target_entity['sharing']['public_links']:
                if link['token'] == token:
                    current_expiry = datetime.strptime(link['expires_at'], '%Y-%m-%d %H:%M:%S')
                    new_expiry = current_expiry + timedelta(days=additional_days)
                    link['expires_at'] = new_expiry.strftime('%Y-%m-%d %H:%M:%S')
                    save_users(users)
                    flash(_('Share link extended by %(days)s days! New expiry: %(expiry)s', days=additional_days, expiry=new_expiry.strftime('%Y-%m-%d')), 'success')
                    break
        
        # Delete link
        elif 'delete_link' in request.form:
            token = request.form['token']
            target_entity['sharing']['public_links'] = [
                link for link in target_entity['sharing']['public_links'] 
                if link['token'] != token
            ]
            save_users(users)
            flash(_('Share link deleted!'), 'success')
    
    # Get all shared lists where current user is a member (for navigation)
    user_shared_lists = [
        user for user in users 
        if user.get('shared_list') and session['username'] in user.get('list_members', [])
    ]
    
    return render_template('manage_sharing.html', 
                         sharing_data=target_entity['sharing'],
                         target_entity=target_entity,
                         user_shared_lists=user_shared_lists,
                         current_target=target_username,
                         datetime=datetime)  # Add this line

@app.route('/shared/<token>')
def shared_list(token):


    if not read_env_variable('ENABLE_LINK_SHARING', 'true').lower() == 'true':
        return render_template('shared_list_expired.html'), 404


    """Public view of a shared gift list or individual user list"""
    users = load_users()
    gift_ideas_data = load_gift_ideas()
    
    # Find the entity (user or shared list) that owns this share token
    share_owner = None
    active_link = None
    is_expired = False
    
    for user in users:
        if 'sharing' in user and 'public_links' in user['sharing']:
            for link in user['sharing']['public_links']:
                if link['token'] == token:
                    # Check if link has expired
                    expires_at = datetime.strptime(link['expires_at'], '%Y-%m-%d %H:%M:%S')
                    if datetime.now() <= expires_at and link.get('is_active', True):
                        share_owner = user
                        active_link = link
                    else:
                        share_owner = user
                        active_link = link
                        is_expired = True
                    break
    
    if not share_owner or not active_link:
        return render_template('shared_list_expired.html'), 404
    
    if is_expired:
        return render_template('shared_list_expired.html'), 410  # 410 Gone
    
    # Get gift ideas for the share owner (could be individual user or shared list)
    user_gift_ideas = [
        idea for idea in gift_ideas_data 
        if idea['user_id'] == share_owner['username']
    ]
    
    # Sort by priority
    user_gift_ideas.sort(key=lambda x: (x.get('priority', float('inf')), x['gift_idea_id']))
    
    # Get currency formatting for display
    imgenabled = read_env_variable('IMGENABLED', 'true').lower() == 'true'
    
    return render_template('shared_list_public.html',
                         gift_ideas=user_gift_ideas,
                         share_owner=share_owner,
                         share_link=active_link,
                         imgenabled=imgenabled,
                         get_full_name=get_full_name,
                         format_currency=format_currency)

@app.route('/shared/<token>/mark_bought/<int:idea_id>', methods=['POST'])
def mark_shared_bought(token, idea_id):
    """Allow visitors to mark items as bought in shared lists"""
    users = load_users()
    gift_ideas_data = load_gift_ideas()
    
    # Find the share link
    share_owner = None
    active_link = None
    
    for user in users:
        if 'sharing' in user and 'public_links' in user['sharing']:
            for link in user['sharing']['public_links']:
                if link['token'] == token and link.get('is_active', True):
                    expires_at = datetime.strptime(link['expires_at'], '%Y-%m-%d %H:%M:%S')
                    if datetime.now() <= expires_at:
                        share_owner = user
                        active_link = link
                    break
    
    if not share_owner or not active_link:
        return jsonify({'error': 'Share link not found or expired'}), 404
    
    if not active_link.get('allow_purchases', False):
        return jsonify({'error': 'Purchases not allowed for this share link'}), 403
    
    # Find the gift idea
    idea = find_idea_by_id(gift_ideas_data, idea_id)
    if not idea or idea['user_id'] != share_owner['username']:
        return jsonify({'error': 'Gift idea not found'}), 404
    
    # Get visitor name from request
    visitor_name = request.json.get('visitor_name', '').strip()
    if not visitor_name:
        return jsonify({'error': 'Visitor name is required'}), 400
    
    # Generate unique visitor ID
    visitor_id = secrets.token_urlsafe(16)
    
    # Mark as bought by visitor
    if not idea.get('bought_by'):
        idea['bought_by'] = f"visitor:{visitor_name}"
        idea['date_bought'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        idea['visitor_id'] = visitor_id
        
        # Track visitor purchase
        if 'visitor_purchases' not in active_link:
            active_link['visitor_purchases'] = []
        active_link['visitor_purchases'].append({
            'idea_id': idea_id,
            'visitor_name': visitor_name,
            'visitor_id': visitor_id,
            'date': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        })
        
        save_gift_ideas(gift_ideas_data)
        save_users(users)
        
        return jsonify({
            'success': True, 
            'message': 'Item marked as purchased',
            'visitor_id': visitor_id
        })
    else:
        return jsonify({'error': 'Item already purchased'}), 400

@app.route('/shared/<token>/mark_not_bought/<int:idea_id>', methods=['POST'])
def mark_shared_not_bought(token, idea_id):
    """Allow visitors to unmark items as bought"""
    users = load_users()
    gift_ideas_data = load_gift_ideas()
    
    # Find the share link
    share_owner = None
    active_link = None
    
    for user in users:
        if 'sharing' in user and 'public_links' in user['sharing']:
            for link in user['sharing']['public_links']:
                if link['token'] == token and link.get('is_active', True):
                    expires_at = datetime.strptime(link['expires_at'], '%Y-%m-%d %H:%M:%S')
                    if datetime.now() <= expires_at:
                        share_owner = user
                        active_link = link
                    break
    
    if not share_owner or not active_link:
        return jsonify({'error': 'Share link not found or expired'}), 404
    
    # Find the gift idea
    idea = find_idea_by_id(gift_ideas_data, idea_id)
    if not idea or idea['user_id'] != share_owner['username']:
        return jsonify({'error': 'Gift idea not found'}), 404
    
    # Get visitor ID from request
    visitor_id = request.json.get('visitor_id')
    if not visitor_id:
        return jsonify({'error': 'Visitor ID required'}), 400
    
    # Check if this visitor made the purchase
    if idea.get('bought_by', '').startswith('visitor:') and idea.get('visitor_id') == visitor_id:
        idea['bought_by'] = None
        idea.pop('date_bought', None)
        idea.pop('visitor_id', None)
        
        # Remove from visitor purchases tracking
        if 'visitor_purchases' in active_link:
            active_link['visitor_purchases'] = [
                purchase for purchase in active_link['visitor_purchases']
                if purchase['idea_id'] != idea_id
            ]
        
        save_gift_ideas(gift_ideas_data)
        save_users(users)
        
        return jsonify({'success': True, 'message': 'Purchase cancelled'})
    else:
        return jsonify({'error': 'You can only cancel your own purchases'}), 403
    
def generate_share_url(token):
    """Generate share URL with proper scheme (HTTPS if available)"""
    # Determine the scheme from headers (in case behind reverse proxy)
    forwarded_proto = request.headers.get('X-Forwarded-Proto', request.scheme)
    scheme = forwarded_proto.split(',')[0].strip()  # Handle multi-value headers
    
    # Generate external URL with proper scheme
    return url_for("shared_list", token=token, _external=True, _scheme=scheme)


@app.route('/admin/update_language', methods=['POST'])
@admin_required
def update_language():
    lang = request.form.get('language', 'en')
    if lang not in _SUPPORTED_CODES:
        flash(_('Invalid language selection.'), 'danger')
        return redirect(url_for('setup_advanced'))

    save_setting("LANGUAGE", lang)
    flash(_('Language updated successfully.'), 'success')
    return redirect(url_for('setup_advanced'))

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5000)