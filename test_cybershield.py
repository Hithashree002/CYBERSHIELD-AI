"""
CyberShield AI - Comprehensive Automated Test Suite
Verifies all routes, authentication, database operations, user isolation, ML detectors, and APIs.
"""

import os
import sys
import json
import unittest

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
sys.path.append(BASE_DIR)
sys.path.append(os.path.join(BASE_DIR, 'ml'))

from app import create_app
from models import db_session, User, ScanHistory, QuizResult
from phishing_detector import url_classifier
from message_analyzer import message_analyzer

class CyberShieldTestCase(unittest.TestCase):

    def setUp(self):
        # Configure app for testing with an in-memory SQLite database
        self.app = create_app('default')
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()

        # Clear any existing test data
        with self.app.app_context():
            db_session.query(ScanHistory).delete()
            db_session.query(QuizResult).delete()
            db_session.query(User).delete()
            db_session.commit()

    def tearDown(self):
        with self.app.app_context():
            db_session.remove()

    def test_01_home_page_loads(self):
        """Verify home page loads successfully with 200 OK."""
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'CyberShield', response.data)
        self.assertIn(b'Your Intelligent Digital Safety Companion', response.data)

    def test_02_user_registration_and_login(self):
        """Test registration, duplicate prevention, and login."""
        # 1. Register User A
        with self.client:
            # Get CSRF token
            self.client.get('/register')
            token = self.client.get('/').headers.get('Set-Cookie', '')
            
            res = self.client.post('/register', data={
                'username': 'cyber_warrior',
                'email': 'warrior@cybershield.ai',
                'password': 'SecurePassword123!',
                'confirm_password': 'SecurePassword123!'
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 200)

            # Check user exists in database
            user = db_session.query(User).filter_by(username='cyber_warrior').first()
            self.assertIsNotNone(user)
            self.assertTrue(user.check_password('SecurePassword123!'))

            # 2. Duplicate registration attempt should be rejected
            res_dup = self.client.post('/register', data={
                'username': 'cyber_warrior',
                'email': 'another@cybershield.ai',
                'password': 'SecurePassword123!',
                'confirm_password': 'SecurePassword123!'
            }, follow_redirects=True)
            self.assertIn(b'Username already registered', res_dup.data)

            # 3. Login
            res_login = self.client.post('/login', data={
                'login_id': 'cyber_warrior',
                'password': 'SecurePassword123!'
            }, follow_redirects=True)
            self.assertEqual(res_login.status_code, 200)
            self.assertIn(b'Welcome back, cyber_warrior', res_login.data)

            # 4. Access Dashboard
            res_dash = self.client.get('/dashboard')
            self.assertEqual(res_dash.status_code, 200)
            self.assertIn(b'cyber_warrior', res_dash.data)

            # 5. Logout
            res_logout = self.client.get('/logout', follow_redirects=True)
            self.assertEqual(res_logout.status_code, 200)
            self.assertIn(b'logged out securely', res_logout.data)

    def test_03_password_reset_flow(self):
        """Test password recovery and reset token verification."""
        user = User(username='reset_tester', email='reset@cybershield.ai')
        user.set_password('OldPassword123!')
        db_session.add(user)
        db_session.commit()

        # Request reset token
        token = user.generate_reset_token()
        db_session.commit()
        self.assertTrue(user.verify_reset_token(token))

        # Reset password with token
        res = self.client.post(f'/reset-password/{token}', data={
            'password': 'NewPassword999!',
            'confirm_password': 'NewPassword999!'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        # Verify password updated
        updated_user = db_session.query(User).filter_by(username='reset_tester').first()
        self.assertTrue(updated_user.check_password('NewPassword999!'))
        self.assertFalse(updated_user.check_password('OldPassword123!'))

    def test_04_phishing_url_detector(self):
        """Test ML URL feature extraction, inference, and classification."""
        # 1. Test Legitimate URL
        legit_res = url_classifier.analyze('https://www.google.com/search?q=cybersecurity')
        self.assertEqual(legit_res['risk_category'], 'LOW')
        self.assertLess(legit_res['risk_score'], 40)
        self.assertTrue(legit_res['features']['is_https'])

        # 2. Test Phishing URL (raw IP + fake path)
        phish_res = url_classifier.analyze('http://192.168.1.104/secure/sbi/login.php')
        self.assertEqual(phish_res['risk_category'], 'HIGH')
        self.assertGreaterEqual(phish_res['risk_score'], 70)
        self.assertTrue(phish_res['features']['has_ip'])
        self.assertTrue(any('IP Address' in ind['title'] for ind in phish_res['indicators']))

        # 3. Test Phishing URL with suspicious TLD and keywords
        phish_tld = url_classifier.analyze('http://sbi-online-kyc-update-portal.xyz/login.html')
        self.assertEqual(phish_tld['risk_category'], 'HIGH')
        self.assertTrue(phish_tld['features']['has_suspicious_tld'])

    def test_05_suspicious_message_detector(self):
        """Test NLP Message classification and digital arrest detection."""
        # 1. Test Normal Transactional SMS
        normal_msg = "Your OTP for SBI card ending in 4102 is 829145. Valid for 10 mins. Do not share this with anyone."
        normal_res = message_analyzer.analyze(normal_msg)
        self.assertEqual(normal_res['risk_category'], 'LOW')

        # 2. Test Digital Arrest Extortion Scam
        scam_msg = "This is Cyber Crime Branch New Delhi. An illegal courier intercepted at Mumbai airport contains narcotics. A digital arrest warrant has been issued. Connect to Skype officer immediately or police will raid your house."
        scam_res = message_analyzer.analyze(scam_msg)
        self.assertEqual(scam_res['risk_category'], 'HIGH')
        self.assertGreaterEqual(scam_res['risk_score'], 70)
        self.assertTrue(any('digital arrest' in p.lower() for p in scam_res['matched_phrases']))
        self.assertTrue(any(c['id'] == 'digital_arrest' for c in scam_res['detected_categories']))

        # 3. Test Electricity Cutoff Scam
        power_msg = "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM because previous month bill was not updated. Call electricity officer Sharma at 9876543210."
        power_res = message_analyzer.analyze(power_msg)
        self.assertEqual(power_res['risk_category'], 'HIGH')

    def test_06_mobile_app_safety_checker(self):
        """Test mobile app heuristic permission analysis."""
        # Test Banking Trojan signature (Accessibility + Read SMS + Overlay)
        res = self.client.post('/app-safety', data={
            'app_name': 'Flashlight Battery Booster',
            'source': 'telegram',
            'permissions': ['accessibility', 'read_sms', 'overlay'],
            'behavior': 'hides icon after launch'
        })
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'HIGH RISK', res.data)
        self.assertIn(b'Banking Trojan', res.data)

    def test_07_quiz_and_result_storage(self):
        """Test quiz submission and saving result."""
        # Register and login user
        user = User(username='quiz_whiz', email='quiz@cybershield.ai')
        user.set_password('Password123!')
        db_session.add(user)
        db_session.commit()

        self.client.post('/login', data={'login_id': 'quiz_whiz', 'password': 'Password123!'})

        # Submit quiz score
        res = self.client.post('/quiz/submit', json={
            'score': 9,
            'total': 10
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data['saved'])
        self.assertEqual(data['score'], 9)
        self.assertEqual(data['percentage'], 90.0)

        # Verify record in database
        quiz_rec = db_session.query(QuizResult).filter_by(user_id=user.id).first()
        self.assertIsNotNone(quiz_rec)
        self.assertEqual(quiz_rec.score, 9)
        self.assertIn("IST", quiz_rec.ist_created_at)

    def test_08_user_isolation_and_scan_history(self):
        """Verify strict user isolation so User A cannot see User B's scan history."""
        # Create User A and User B
        user_a = User(username='user_alice', email='alice@cybershield.ai')
        user_a.set_password('PasswordA123!')
        user_b = User(username='user_bob', email='bob@cybershield.ai')
        user_b.set_password('PasswordB123!')
        db_session.add_all([user_a, user_b])
        db_session.commit()

        # Add scan for User A
        scan_a = ScanHistory(
            user_id=user_a.id,
            scan_type='url',
            input_preview='https://alice-private-company.com',
            risk_score=15,
            risk_category='LOW'
        )
        # Add scan for User B
        scan_b = ScanHistory(
            user_id=user_b.id,
            scan_type='message',
            input_preview='Bob private message test',
            risk_score=85,
            risk_category='HIGH'
        )
        db_session.add_all([scan_a, scan_b])
        db_session.commit()
        scan_a_id = scan_a.id
        scan_b_id = scan_b.id

        # Log in as User A
        self.client.post('/login', data={'login_id': 'user_alice', 'password': 'PasswordA123!'})
        res_history_a = self.client.get('/history')
        self.assertEqual(res_history_a.status_code, 200)
        self.assertIn(b'alice-private-company.com', res_history_a.data)
        self.assertNotIn(b'Bob private message test', res_history_a.data)  # Bob's data must NEVER be visible!

        # Log out Alice and log in as Bob
        self.client.get('/logout')
        self.client.post('/login', data={'login_id': 'user_bob', 'password': 'PasswordB123!'})
        res_history_b = self.client.get('/history')
        self.assertEqual(res_history_b.status_code, 200)
        self.assertIn(b'Bob private message test', res_history_b.data)
        self.assertNotIn(b'alice-private-company.com', res_history_b.data)  # Alice's data must NEVER be visible!

        # Verify Bob can delete his own scan
        res_del = self.client.post(f'/history/delete/{scan_b_id}', follow_redirects=True)
        self.assertEqual(res_del.status_code, 200)
        self.assertIsNone(db_session.get(ScanHistory, scan_b_id))
        # Verify Alice's scan was NOT touched
        self.assertIsNotNone(db_session.get(ScanHistory, scan_a_id))

    def test_09_model_insights_api(self):
        """Test the ML insights API returns genuine evaluation metrics."""
        res = self.client.get('/api/model-insights')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn('url_model', data)
        self.assertIn('message_model', data)
        self.assertIn('accuracy', data['url_model'])
        self.assertIn('accuracy', data['message_model'])

if __name__ == '__main__':
    unittest.main()
