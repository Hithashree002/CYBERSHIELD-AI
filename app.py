"""
CyberShield AI - Intelligent Digital Safety Companion
Main Flask Application Factory & Route Controller
"""

import os
import sys
import json
import secrets
from datetime import datetime, timezone, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, session, abort
)
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user
)

# Add current directory and ML directory to Python path
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
sys.path.append(BASE_DIR)
sys.path.append(os.path.join(BASE_DIR, 'ml'))

from config import config_by_name
from models import init_db, db_session, User, ScanHistory, QuizResult
from phishing_detector import url_classifier
from message_analyzer import message_analyzer

def create_app(config_name='default'):
    app = Flask(__name__)
    config_obj = config_by_name.get(config_name, config_by_name['default'])
    app.config.from_object(config_obj)

    # Initialize Database and scoped session
    init_db(app.config['SQLALCHEMY_DATABASE_URI'])

    @app.teardown_appcontext
    def shutdown_session(exception=None):
        if db_session:
            db_session.remove()

    # Initialize Flask-Login
    login_manager = LoginManager()
    login_manager.login_view = 'login'
    login_manager.login_message = 'Please log in to access your private scan history and personalized dashboard.'
    login_manager.login_message_category = 'warning'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db_session.get(User, int(user_id))

    # CSRF Protection Middleware
    @app.before_request
    def csrf_protect():
        if app.config.get('TESTING'):
            return

        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_hex(16)
        
        # Enforce CSRF on state-changing POST requests (except if JSON API with header)
        if request.method == 'POST':
            token = request.form.get('csrf_token') or request.headers.get('X-CSRFToken')
            if not token or token != session.get('csrf_token'):
                # Allow JSON requests if internal token matches
                if request.is_json:
                    json_token = request.json.get('csrf_token') if request.json else None
                    if json_token and json_token == session.get('csrf_token'):
                        return
                # If CSRF validation fails
                if request.path in ['/register', '/login', '/forgot-password', '/reset-password', '/history/clear']:
                    flash('Session security token expired. Please try again.', 'danger')
                    return redirect(request.referrer or url_for('index'))

    # Context Processor for Global Variables
    @app.context_processor
    def inject_global_data():
        ist_now = datetime.now(timezone(timedelta(hours=5, minutes=30)))
        return {
            'csrf_token': session.get('csrf_token', ''),
            'current_time_ist': ist_now.strftime('%d %b %Y, %I:%M %p IST'),
            'app_name': 'CyberShield AI',
            'tagline': 'Your Intelligent Digital Safety Companion'
        }

    # =========================================================================
    # 1. PUBLIC ROUTES & HOME PAGE
    # =========================================================================

    @app.route('/')
    def index():
        """Home page with hero, live threat counters, features, quick demo, and CTAs."""
        # Load ML model performance summary for live model badges
        url_metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'url_metrics.json')
        msg_metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'message_metrics.json')
        
        url_metrics = {}
        msg_metrics = {}
        if os.path.exists(url_metrics_path):
            with open(url_metrics_path, 'r', encoding='utf-8') as f:
                url_metrics = json.load(f)
        if os.path.exists(msg_metrics_path):
            with open(msg_metrics_path, 'r', encoding='utf-8') as f:
                msg_metrics = json.load(f)

        return render_template('index.html', url_metrics=url_metrics, msg_metrics=msg_metrics)

    @app.route('/dashboard')
    @login_required
    def dashboard():
        """Personalized dashboard for authenticated users."""
        user_scans = db_session.query(ScanHistory).filter_by(user_id=current_user.id).order_by(ScanHistory.created_at.desc()).limit(5).all()
        total_scans = db_session.query(ScanHistory).filter_by(user_id=current_user.id).count()
        url_scans_count = db_session.query(ScanHistory).filter_by(user_id=current_user.id, scan_type='url').count()
        msg_scans_count = db_session.query(ScanHistory).filter_by(user_id=current_user.id, scan_type='message').count()
        app_scans_count = db_session.query(ScanHistory).filter_by(user_id=current_user.id, scan_type='app').count()
        
        latest_quiz = db_session.query(QuizResult).filter_by(user_id=current_user.id).order_by(QuizResult.created_at.desc()).first()
        high_risk_count = db_session.query(ScanHistory).filter_by(user_id=current_user.id, risk_category='HIGH').count()

        return render_template(
            'dashboard.html',
            user_scans=user_scans,
            total_scans=total_scans,
            url_scans_count=url_scans_count,
            msg_scans_count=msg_scans_count,
            app_scans_count=app_scans_count,
            high_risk_count=high_risk_count,
            latest_quiz=latest_quiz
        )

    # =========================================================================
    # 2. USER AUTHENTICATION ROUTES
    # =========================================================================

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))

        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip().lower()
            password = request.form.get('password', '')
            confirm_password = request.form.get('confirm_password', '')

            # Validation
            if not username or len(username) < 3 or len(username) > 30:
                flash('Username must be between 3 and 30 characters.', 'danger')
                return render_template('register.html')
            
            if not email or '@' not in email or '.' not in email:
                flash('Please provide a valid email address.', 'danger')
                return render_template('register.html')

            if len(password) < 8:
                flash('Password must be at least 8 characters long.', 'danger')
                return render_template('register.html')

            if password != confirm_password:
                flash('Passwords do not match.', 'danger')
                return render_template('register.html')

            # Duplicate account prevention
            existing_user = db_session.query(User).filter(
                (User.username == username) | (User.email == email)
            ).first()

            if existing_user:
                if existing_user.username == username:
                    flash('Username already registered. Please select another.', 'warning')
                else:
                    flash('Email address already registered. Please log in.', 'warning')
                return render_template('register.html')

            # Create User
            new_user = User(username=username, email=email)
            new_user.set_password(password)

            try:
                db_session.add(new_user)
                db_session.commit()
                flash('Account created successfully! You can now log in.', 'success')
                return redirect(url_for('login'))
            except Exception as e:
                db_session.rollback()
                flash('A database error occurred during registration. Please try again.', 'danger')
                return render_template('register.html')

        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))

        if request.method == 'POST':
            login_id = request.form.get('login_id', '').strip()
            password = request.form.get('password', '')
            remember = bool(request.form.get('remember'))

            if not login_id or not password:
                flash('Please enter both identifier and password.', 'warning')
                return render_template('login.html')

            user = db_session.query(User).filter(
                (User.username == login_id) | (User.email == login_id.lower())
            ).first()

            if user and user.check_password(password):
                login_user(user, remember=remember)
                flash(f'Welcome back, {user.username}! Security shield is active.', 'success')
                next_page = request.args.get('next')
                return redirect(next_page or url_for('dashboard'))
            else:
                flash('Invalid credentials. Please verify your username/email and password.', 'danger')

        return render_template('login.html')

    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        flash('You have been logged out securely.', 'info')
        return redirect(url_for('index'))

    @app.route('/forgot-password', methods=['GET', 'POST'])
    def forgot_password():
        """Forgot password with secure reset link generation."""
        reset_link = None
        if request.method == 'POST':
            email = request.form.get('email', '').strip().lower()
            user = db_session.query(User).filter_by(email=email).first()

            if user:
                token = user.generate_reset_token(expiry_minutes=15)
                db_session.commit()
                reset_link = url_for('reset_password', token=token, _external=True)
                flash('A secure password reset link has been generated. It is valid for 15 minutes.', 'success')
            else:
                # Security best practice: don't disclose whether email exists
                flash('If this email is registered, a password reset link has been generated.', 'info')

        return render_template('forgot_password.html', reset_link=reset_link)

    @app.route('/reset-password/<token>', methods=['GET', 'POST'])
    def reset_password(token):
        """Reset password using secure token."""
        user = db_session.query(User).filter_by(reset_token=token).first()
        if not user or not user.verify_reset_token(token):
            flash('The password reset token is invalid or has expired. Please request a new one.', 'danger')
            return redirect(url_for('forgot_password'))

        if request.method == 'POST':
            password = request.form.get('password', '')
            confirm_password = request.form.get('confirm_password', '')

            if len(password) < 8:
                flash('Password must be at least 8 characters long.', 'danger')
                return render_template('reset_password.html', token=token)

            if password != confirm_password:
                flash('Passwords do not match.', 'danger')
                return render_template('reset_password.html', token=token)

            user.set_password(password)
            user.clear_reset_token()
            db_session.commit()

            flash('Your password has been successfully reset! You can now log in.', 'success')
            return redirect(url_for('login'))

        return render_template('reset_password.html', token=token)

    # =========================================================================
    # 3. AI PHISHING URL DETECTOR MODULE
    # =========================================================================

    @app.route('/phishing-detector', methods=['GET', 'POST'])
    def phishing_detector():
        result = None
        url_input = ""

        if request.method == 'POST':
            url_input = request.form.get('url', '').strip()
            if url_input:
                result = url_classifier.analyze(url_input)

                # Save scan history if user is authenticated
                if current_user.is_authenticated and 'error' not in result:
                    scan = ScanHistory(
                        user_id=current_user.id,
                        scan_type='url',
                        input_preview=url_input[:200],
                        risk_score=result['risk_score'],
                        risk_category=result['risk_category'],
                        details_json=json.dumps({
                            'url': result['url'],
                            'hostname': result['hostname'],
                            'ml_prob': result['ml_probability'],
                            'indicators_count': len(result['indicators']),
                            'indicators': [ind['title'] for ind in result['indicators']]
                        })
                    )
                    db_session.add(scan)
                    db_session.commit()

        # Load ML model metrics for display
        metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'url_metrics.json')
        model_metrics = {}
        if os.path.exists(metrics_path):
            with open(metrics_path, 'r', encoding='utf-8') as f:
                model_metrics = json.load(f)

        return render_template(
            'phishing_detector.html',
            result=result,
            url_input=url_input,
            model_metrics=model_metrics
        )

    @app.route('/api/analyze-url', methods=['POST'])
    def api_analyze_url():
        """JSON API endpoint for AJAX URL analysis."""
        data = request.get_json(silent=True) or {}
        raw_url = data.get('url', '').strip()
        if not raw_url:
            return jsonify({'error': 'Please enter a URL to analyze.'}), 400

        result = url_classifier.analyze(raw_url)

        if current_user.is_authenticated and 'error' not in result:
            scan = ScanHistory(
                user_id=current_user.id,
                scan_type='url',
                input_preview=raw_url[:200],
                risk_score=result['risk_score'],
                risk_category=result['risk_category'],
                details_json=json.dumps({
                    'url': result['url'],
                    'hostname': result['hostname'],
                    'ml_prob': result['ml_probability'],
                    'indicators_count': len(result['indicators']),
                    'indicators': [ind['title'] for ind in result['indicators']]
                })
            )
            db_session.add(scan)
            db_session.commit()
            result['saved_to_history'] = True
        else:
            result['saved_to_history'] = False

        return jsonify(result)

    # =========================================================================
    # 4. AI SUSPICIOUS MESSAGE & SCAM DETECTOR
    # =========================================================================

    @app.route('/message-detector', methods=['GET', 'POST'])
    def message_detector():
        result = None
        message_input = ""

        if request.method == 'POST':
            message_input = request.form.get('message', '').strip()
            if message_input:
                result = message_analyzer.analyze(message_input)

                if current_user.is_authenticated and 'error' not in result:
                    scan = ScanHistory(
                        user_id=current_user.id,
                        scan_type='message',
                        input_preview=message_input[:200],
                        risk_score=result['risk_score'],
                        risk_category=result['risk_category'],
                        details_json=json.dumps({
                            'summary': result['summary'],
                            'nlp_prob': result['nlp_probability'],
                            'categories': [c['name'] for c in result['detected_categories']],
                            'matched_phrases': result['matched_phrases']
                        })
                    )
                    db_session.add(scan)
                    db_session.commit()

        # Load NLP metrics
        metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'message_metrics.json')
        model_metrics = {}
        if os.path.exists(metrics_path):
            with open(metrics_path, 'r', encoding='utf-8') as f:
                model_metrics = json.load(f)

        return render_template(
            'message_detector.html',
            result=result,
            message_input=message_input,
            model_metrics=model_metrics
        )

    @app.route('/api/analyze-message', methods=['POST'])
    def api_analyze_message():
        """JSON API endpoint for AJAX message analysis."""
        data = request.get_json(silent=True) or {}
        raw_message = data.get('message', '').strip()
        if not raw_message:
            return jsonify({'error': 'Please enter or paste a message to analyze.'}), 400

        result = message_analyzer.analyze(raw_message)

        if current_user.is_authenticated and 'error' not in result:
            scan = ScanHistory(
                user_id=current_user.id,
                scan_type='message',
                input_preview=raw_message[:200],
                risk_score=result['risk_score'],
                risk_category=result['risk_category'],
                details_json=json.dumps({
                    'summary': result['summary'],
                    'nlp_prob': result['nlp_probability'],
                    'categories': [c['name'] for c in result['detected_categories']],
                    'matched_phrases': result['matched_phrases']
                })
            )
            db_session.add(scan)
            db_session.commit()
            result['saved_to_history'] = True
        else:
            result['saved_to_history'] = False

        return jsonify(result)

    # =========================================================================
    # 5. DIGITAL ARREST SCAM AWARENESS MODULE
    # =========================================================================

    @app.route('/digital-arrest')
    def digital_arrest():
        """Interactive Digital Arrest Scam Awareness Simulator."""
        return render_template('digital_arrest.html')

    # =========================================================================
    # 6. MOBILE APPLICATION SAFETY CHECKER
    # =========================================================================

    @app.route('/app-safety', methods=['GET', 'POST'])
    def app_safety():
        result = None
        app_name = ""

        if request.method == 'POST':
            app_name = request.form.get('app_name', '').strip()
            source = request.form.get('source', 'playstore')
            permissions = request.form.getlist('permissions')
            behavior = request.form.get('behavior', '').strip()

            if app_name:
                # Calculate permission risk score
                base_score = 0
                high_risk_flags = []

                # High risk individual permissions
                perm_weights = {
                    'accessibility': (45, 'Accessibility Service: Grants total screen read and click simulation privileges.'),
                    'read_sms': (30, 'Read SMS: Can read sensitive 2FA / OTP verification codes.'),
                    'send_sms': (25, 'Send SMS: Can send premium-rate SMS without your knowledge.'),
                    'overlay': (35, 'Display Overlay: Allows drawing deceptive login prompts over legitimate apps.'),
                    'device_admin': (40, 'Device Administrator: Prevents easy uninstallation and can lock device.'),
                    'contacts': (15, 'Read Contacts: Harvests personal address books for harassment.'),
                    'background_location': (20, 'Background Location: Continuous real-time geolocation tracking.'),
                    'camera': (15, 'Camera Access: Potential covert recording.'),
                    'microphone': (15, 'Microphone Access: Potential ambient listening.'),
                    'install_unknown': (35, 'Install Unknown Apps: Dropper malware signature.'),
                    'storage': (10, 'All Files Storage: Inspects personal documents, photos, and media.')
                }

                for p in permissions:
                    if p in perm_weights:
                        w, desc = perm_weights[p]
                        base_score += w
                        if w >= 25:
                            high_risk_flags.append(desc)

                # Toxic combinations (Banking Trojan pattern)
                if 'accessibility' in permissions and 'read_sms' in permissions:
                    base_score += 25
                    high_risk_flags.append("CRITICAL COMBINATION: Accessibility + Read SMS is the standard fingerprint of Android Banking Trojans (e.g., TeaBot, SharkBot).")

                if 'overlay' in permissions and 'accessibility' in permissions:
                    base_score += 20
                    high_risk_flags.append("CRITICAL COMBINATION: Overlay + Accessibility allows credential phishing via fake banking screen injection.")

                # Sideloading penalty
                if source in ['telegram', 'apk_website', 'sms_link']:
                    base_score += 35
                    high_risk_flags.append("Untrusted Source: Sideloading outside Google Play Store bypasses Play Protect security vetting.")

                # Suspicious behavior keyword checks
                behavior_lower = behavior.lower()
                if any(w in behavior_lower for w in ['hide', 'hidden icon', 'disappear', 'battery optimization ignore', 'play protect disable']):
                    base_score += 30
                    high_risk_flags.append("Suspicious Stealth Behavior: App attempts to hide its launcher icon or bypass system security.")

                risk_score = min(100, max(5, base_score))

                if risk_score >= 70:
                    risk_category = 'HIGH'
                    badge_color = 'danger'
                elif risk_score >= 40:
                    risk_category = 'MEDIUM'
                    badge_color = 'warning'
                else:
                    risk_category = 'LOW'
                    badge_color = 'success'

                result = {
                    'app_name': app_name,
                    'source': source,
                    'permissions': permissions,
                    'risk_score': risk_score,
                    'risk_category': risk_category,
                    'badge_color': badge_color,
                    'high_risk_flags': high_risk_flags,
                    'disclaimer': 'Static heuristic permission analysis. Does not perform dynamic sandbox binary execution.'
                }

                if current_user.is_authenticated:
                    scan = ScanHistory(
                        user_id=current_user.id,
                        scan_type='app',
                        input_preview=f"App: {app_name} ({source})",
                        risk_score=risk_score,
                        risk_category=risk_category,
                        details_json=json.dumps({
                            'app_name': app_name,
                            'source': source,
                            'permissions_count': len(permissions),
                            'flags': high_risk_flags
                        })
                    )
                    db_session.add(scan)
                    db_session.commit()

        return render_template('app_safety.html', result=result, app_name=app_name)

    # =========================================================================
    # 7. CYBERSECURITY AWARENESS QUIZ
    # =========================================================================

    @app.route('/quiz')
    def quiz():
        return render_template('quiz.html')

    @app.route('/quiz/submit', methods=['POST'])
    def quiz_submit():
        data = request.get_json(silent=True) or {}
        score = int(data.get('score', 0))
        total = int(data.get('total', 10))
        percentage = round((score / total) * 100, 1)

        category = "Cyber Guardian (Expert)" if percentage >= 80 else ("Security Aware (Intermediate)" if percentage >= 50 else "High Risk (Needs Improvement)")

        if current_user.is_authenticated:
            result = QuizResult(
                user_id=current_user.id,
                score=score,
                total_questions=total,
                percentage=percentage,
                category=category
            )
            db_session.add(result)
            db_session.commit()
            return jsonify({
                'success': True,
                'saved': True,
                'score': score,
                'total': total,
                'percentage': percentage,
                'category': category
            })

        return jsonify({
            'success': True,
            'saved': False,
            'score': score,
            'total': total,
            'percentage': percentage,
            'category': category
        })

    # =========================================================================
    # 8. PERSONAL SCAN HISTORY
    # =========================================================================

    @app.route('/history')
    @login_required
    def history():
        scan_type_filter = request.args.get('type')
        query = db_session.query(ScanHistory).filter_by(user_id=current_user.id)
        
        if scan_type_filter in ['url', 'message', 'app']:
            query = query.filter_by(scan_type=scan_type_filter)

        scans = query.order_by(ScanHistory.created_at.desc()).all()

        return render_template('history.html', scans=scans, current_filter=scan_type_filter)

    @app.route('/history/delete/<int:scan_id>', methods=['POST'])
    @login_required
    def delete_scan(scan_id):
        scan = db_session.query(ScanHistory).filter_by(id=scan_id, user_id=current_user.id).first()
        if not scan:
            flash('Scan record not found or unauthorized.', 'danger')
            return redirect(url_for('history'))

        try:
            db_session.delete(scan)
            db_session.commit()
            flash('Scan record removed.', 'info')
        except Exception:
            db_session.rollback()
            flash('Failed to delete scan record.', 'danger')

        return redirect(url_for('history'))

    @app.route('/history/clear', methods=['POST'])
    @login_required
    def clear_history():
        try:
            db_session.query(ScanHistory).filter_by(user_id=current_user.id).delete()
            db_session.commit()
            flash('Your private scan history has been cleared completely.', 'success')
        except Exception:
            db_session.rollback()
            flash('Error clearing scan history.', 'danger')

        return redirect(url_for('history'))

    # =========================================================================
    # 9. AI MODEL INSIGHTS API
    # =========================================================================

    @app.route('/api/model-insights')
    def model_insights():
        url_metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'url_metrics.json')
        msg_metrics_path = os.path.join(app.config['SAVED_MODELS_DIR'], 'message_metrics.json')

        url_metrics = {}
        msg_metrics = {}
        if os.path.exists(url_metrics_path):
            with open(url_metrics_path, 'r', encoding='utf-8') as f:
                url_metrics = json.load(f)
        if os.path.exists(msg_metrics_path):
            with open(msg_metrics_path, 'r', encoding='utf-8') as f:
                msg_metrics = json.load(f)

        return jsonify({
            'url_model': url_metrics,
            'message_model': msg_metrics
        })

    # Error Handlers
    @app.errorhandler(404)
    def page_not_found(e):
        return render_template('base.html', error_code=404, error_message="Security Check: The requested page does not exist."), 404

    @app.errorhandler(500)
    def internal_server_error(e):
        return render_template('base.html', error_code=500, error_message="Internal Server Exception. The cybersecurity engine intercepted an unexpected error."), 500

    return app

app = create_app()

if __name__ == '__main__':
    # Default local execution port 5000
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=True)
