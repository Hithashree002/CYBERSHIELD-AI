"""
CyberShield AI - Suspicious Message & Digital Arrest Scam Analyzer
Combines Natural Language Processing (TF-IDF + Naive Bayes) with Deep Heuristic Scam Taxonomy.
"""

import os
import re
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAVED_MODELS_DIR = os.path.join(BASE_DIR, 'saved_models')
MODEL_PATH = os.path.join(SAVED_MODELS_DIR, 'message_model.joblib')
VECTORIZER_PATH = os.path.join(SAVED_MODELS_DIR, 'message_vectorizer.joblib')

SCAM_TAXONOMY = {
    'digital_arrest': {
        'name': 'Digital Arrest & Police Impersonation Scam',
        'severity': 95,
        'patterns': [
            r'\b(digital arrest|digital interrogation|digital court)\b',
            r'\b(cbi|crime branch|ed summons|enforcement directorate|narcotics control bureau|ncb)\b',
            r'\b(arrest warrant|court warrant|e-summons|section 420|ndps act)\b',
            r'\b(skype|video interrogation|stay on video call|do not disconnect)\b',
            r'\b(customs airport|illegal consignment|mdma|narcotics parcel|fake passports)\b',
            r'\b(police raid|anti-terror squad|lookout circular|residential address raid)\b',
            r'\b(rbi verification escrow|verification escrow account|innocence deposit)\b'
        ],
        'explanation': 'Scammers pretend to be police, CBI, or customs officers saying illegal parcels exist under your name. They terrify you over video calls and claim you are under "digital arrest" to steal money. Real police never arrest people on video calls.'
    },
    'banking_kyc': {
        'name': 'Fake Bank & KYC Account Block Scam',
        'severity': 85,
        'patterns': [
            r'\b(yono|sbi|hdfc|icici|axis|pnb|paytm wallet)\b.*?\b(suspended|blocked|deactivated|frozen|expire)\b',
            r'\b(pan kyc|aadhaar kyc|biometric kyc|update kyc|kyc verification|pending pan)\b',
            r'\b(debit card block|card blocked|unfreeze your balance|revalidate)\b',
            r'\b(atm pin|netbanking password|cvv|transaction limit)\b'
        ],
        'explanation': 'Scammers try to scare you by claiming your bank account or debit card will be blocked immediately. They try to get you to open a fake link and steal your bank details.'
    },
    'otp_harvest': {
        'name': 'OTP & Password Theft Attempt',
        'severity': 90,
        'patterns': [
            r'\b(share otp|send otp|provide otp|tell otp|6-digit code|verification code)\b',
            r'\b(cancel transaction|cancel unauthorized debit|reverse charge)\b.*?\b(otp|code|call)\b',
            r'\b(share your password|enter netbanking password)\b'
        ],
        'explanation': 'Real banks and official companies will NEVER ask you to tell them your OTP, password, or PIN to cancel a transaction or keep your account open.'
    },
    'lottery_reward': {
        'name': 'Fake Lottery, Cash Prize & Gift Scam',
        'severity': 75,
        'patterns': [
            r'\b(kbc|kaun banega crorepati|lucky draw|won rs|won 25,00,000|won 50,00,000)\b',
            r'\b(unredeemed reward points|convert into cash|reward points expiring)\b',
            r'\b(spin wheel|free iphone|festive giveaway|lottery manager)\b',
            r'\b(pay shipping fee|claim bonus|claim prize)\b'
        ],
        'explanation': 'Scammers promise huge cash prizes or free gifts, then ask you to pay an advance "fee" or enter your bank information. These prizes are 100% fake.'
    },
    'utility_threat': {
        'name': 'Fake Electricity & Utility Cut-off Warning',
        'severity': 80,
        'patterns': [
            r'\b(disconnected tonight|cut off tonight|power disconnected)\b',
            r'\b(previous month bill was not updated|electricity officer)\b',
            r'\b(water supply cut off|trai disconnected|sim card disconnected)\b',
            r'\b(e-challan penalty|vehicle confiscation|court summon)\b'
        ],
        'explanation': 'Scammers pretend to be electricity or utility staff, threatening to cut off your power tonight unless you call an unknown phone number or pay them immediately.'
    },
    'job_task_scam': {
        'name': 'Fake Work-From-Home & Easy Task Scam',
        'severity': 70,
        'patterns': [
            r'\b(work from home|like youtube videos|rate hotels|daily payout|earn rs \d+)\b',
            r'\b(telegram hr|no experience needed|task completion|daily income)\b',
            r'\b(instant paperless loan|loan without cibil|loansmart)\b'
        ],
        'explanation': 'Scammers offer easy daily money for liking videos or rating hotels. They give you a small amount first to earn your trust, then demand thousands of rupees for special tasks and steal your money.'
    },
    'urgency_coercion': {
        'name': 'High Pressure & Fear Tactics',
        'severity': 65,
        'patterns': [
            r'\b(within \d+ hours?|within \d+ minutes?|tonight at 9:30|immediately|urgent notice)\b',
            r'\b(do not tell your family|keep confidential|emergency transfer)\b',
            r'\b(hospital emergency|road accident|need bail money)\b'
        ],
        'explanation': 'Scammers create panic by giving short deadlines and telling you not to talk to your family, so you pay money before you have time to think.'
    }
}

class SuspiciousMessageAnalyzer:
    """Combines NLP classification and heuristic pattern analysis."""

    def __init__(self):
        self.model = None
        self.vectorizer = None
        self._load_model()

    def _load_model(self):
        if os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                self.vectorizer = joblib.load(VECTORIZER_PATH)
            except Exception as e:
                print(f"[CyberShield AI] Warning: Could not load Message NLP model: {e}")
                self.model = None
                self.vectorizer = None

    def analyze(self, text):
        """
        Analyzes SMS, WhatsApp, Email, or scam messages.
        Returns risk score (0-100), category, detected phrases, threat types, and safety actions.
        """
        if not text or not text.strip():
            return {'error': 'Please enter or paste a message to analyze.'}

        clean_text = text.strip()
        lower_text = clean_text.lower()

        detected_categories = []
        matched_phrases = []
        max_heuristic_severity = 0

        # Run taxonomy pattern checks
        for cat_key, cat_data in SCAM_TAXONOMY.items():
            matched_in_cat = []
            for pattern in cat_data['patterns']:
                matches = re.findall(pattern, lower_text, re.IGNORECASE)
                if matches:
                    for m in matches:
                        phrase = m if isinstance(m, str) else m[0]
                        if phrase and phrase not in matched_phrases:
                            matched_phrases.append(phrase)
                            matched_in_cat.append(phrase)

            if matched_in_cat:
                detected_categories.append({
                    'id': cat_key,
                    'name': cat_data['name'],
                    'severity': cat_data['severity'],
                    'explanation': cat_data['explanation'],
                    'matched_keywords': list(set(matched_in_cat))
                })
                if cat_data['severity'] > max_heuristic_severity:
                    max_heuristic_severity = cat_data['severity']

        # Check for suspicious links or file extensions inside message
        has_suspicious_link = bool(re.search(r'https?://[^\s]+|\bbit\.ly/\w+|\btinyurl\.com/\w+|\b\.xyz\b|\b\.top\b|\b\.buzz\b', lower_text))
        has_apk = bool(re.search(r'\.apk\b|\.exe\b|\.scr\b', lower_text))

        if has_apk:
            matched_phrases.append('malicious apk/executable attachment')
            max_heuristic_severity = max(max_heuristic_severity, 90)
            detected_categories.append({
                'id': 'malware_apk',
                'name': 'Harmful Android App File (.APK)',
                'severity': 90,
                'explanation': 'This message tells you to install an app file from outside the official Google Play Store. These files often contain viruses that steal your SMS OTPs and drain your bank account.',
                'matched_keywords': ['direct .apk download link']
            })

        if has_suspicious_link and not any(c['id'] == 'banking_kyc' for c in detected_categories):
            matched_phrases.append('unverified web link')
            max_heuristic_severity = max(max_heuristic_severity, 60)

        # NLP Machine Learning Prediction
        nlp_prob = 0.0
        nlp_confidence_label = "NLP model not loaded"

        if self.model and self.vectorizer:
            try:
                vec = self.vectorizer.transform([clean_text])
                prob_array = self.model.predict_proba(vec)[0]
                nlp_prob = float(prob_array[1])  # Class 1: Scam / Suspicious
                nlp_confidence_label = f"{round(nlp_prob * 100, 1)}% Scam Probability"
            except Exception as e:
                print(f"NLP prediction error: {e}")
                nlp_prob = min(max_heuristic_severity / 100.0, 1.0)
        else:
            nlp_prob = min(max_heuristic_severity / 100.0, 1.0)

                # Combined Transparent Scoring Formula
        nlp_score = nlp_prob * 100.0

        if detected_categories:
            # Explicit scam patterns receive higher weight
            combined_score = round(
                0.40 * nlp_score + 0.60 * max_heuristic_severity
            )
        else:
            # Reduce the influence of ML-only predictions
            combined_score = round(nlp_score * 0.50)

        # Detect common legitimate banking notification language
        legitimate_bank_patterns = [
            r'\baccount statement\b',
            r'\bstatement for \w+\b',
            r'\bthank you for banking with us\b',
            r'\btransaction successful\b',
            r'\bsalary credited\b',
            r'\bdeposit received\b'
        ]

        is_normal_bank_notification = any(
            re.search(pattern, lower_text)
            for pattern in legitimate_bank_patterns
        )

        # Reduce false positives for ordinary bank notifications
        if (is_normal_bank_notification and
                not detected_categories and
                not has_suspicious_link and
                not has_apk):
            combined_score = min(combined_score, 20)

        combined_score = max(0, min(100, combined_score))

        # Categorize
        if combined_score >= 70:
            risk_category = 'HIGH'
            badge_color = 'danger'
        elif combined_score >= 40:
            risk_category = 'MEDIUM'
            badge_color = 'warning'
        else:
            risk_category = 'LOW'
            badge_color = 'success'
        # Build Actionable Safety Recommendations
        recommendations = []
        is_digital_arrest = any(c['id'] == 'digital_arrest' for c in detected_categories)

        if is_digital_arrest:
            recommendations.append("HANG UP IMMEDIATELY. There is NO legal 'Digital Arrest' under Indian Law or Police rules.")
            recommendations.append("Police, CBI, ED, and Customs NEVER arrest anyone or conduct trials over Skype, WhatsApp, or video calls.")
            recommendations.append("NEVER send money to any 'RBI verification' or 'security deposit' account.")
            recommendations.append("Report this right away to the National Cyber Crime Helpline at 1930 or online at cybercrime.gov.in.")
        elif risk_category == 'HIGH':
            recommendations.append("DO NOT click any links, open attachments, or call phone numbers mentioned in this message.")
            recommendations.append("NEVER share an OTP, password, UPI PIN, or ATM PIN with anyone.")
            recommendations.append("Do not reply to the sender. Block the sender and report the message as spam.")
            recommendations.append("If your bank or utility account was threatened, call the official number on your card or bill directly.")
        elif risk_category == 'MEDIUM':
            recommendations.append("Check the sender name carefully. Real bank and company text messages have verified sender IDs.")
            recommendations.append("Do not click links inside unexpected messages. Instead, visit the official website directly.")
            recommendations.append("Be very careful with sudden prize claims or job offers on Telegram and WhatsApp.")
        else:
            recommendations.append("This message does not appear to show common scam or threat words.")
            recommendations.append("Always remember: never share your private OTPs or banking PINs with anyone.")

        # Summary Explanation
        if is_digital_arrest:
            summary = "HIGH DANGER: This message is a Digital Arrest scam where fraudsters pretend to be police to scare you into sending money."
        elif detected_categories:
            threat_names = ", ".join([c['name'] for c in detected_categories[:2]])
            summary = f"Common scam patterns detected: {threat_names}."
        elif risk_category == 'LOW':
            summary = "The message appears to be normal communication without obvious scam, threat, or phishing indicators."
        else:
            summary = "This message contains somewhat suspicious words. Please check the highlighted phrases and be careful."

        return {
            'text': clean_text,
            'risk_score': combined_score,
            'risk_category': risk_category,
            'badge_color': badge_color,
            'nlp_probability': round(nlp_prob * 100, 1),
            'nlp_confidence_label': nlp_confidence_label,
            'detected_categories': detected_categories,
            'matched_phrases': list(set(matched_phrases)),
            'summary': summary,
            'recommendations': recommendations
        }

# Global singleton instance
message_analyzer = SuspiciousMessageAnalyzer()
