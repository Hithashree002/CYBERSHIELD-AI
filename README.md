# CyberShield AI 🛡️
### *Your Intelligent Digital Safety Companion*

CyberShield AI is an AI-powered cybersecurity awareness and threat detection web application developed as a 3rd-semester Computer Science and Engineering (Artificial Intelligence and Machine Learning) project.

The platform combines Machine Learning, Natural Language Processing (NLP), and rule-based security analysis to help users identify suspicious URLs, detect scam messages, understand digital arrest fraud, evaluate Android application permissions, and improve their cybersecurity awareness.
---

## 🌟 Key Capabilities & Modules

1. **AI-Based Phishing URL Detector**
   - Extracts **20 structural and lexical features** (entropy, subdomains, HTTPS usage, IP address hosting, abusive TLDs, credential keywords, @ redirections, etc.).
   - Evaluates URLs against a trained **Scikit-learn Random Forest Classifier** (100 estimators).
   - Generates a transparent risk score (0 to 100), risk category (`LOW`, `MEDIUM`, `HIGH`), specific indicators, and safety recommendations.
   - **Zero-Execution Sandbox**: Never navigates to or opens submitted URLs.

2. **AI-Powered Suspicious Message Detector**
   - Natural Language Processing (NLP) pipeline with **TF-IDF n-gram vectorization** + **Complement Naive Bayes**.
   - Identifies Digital Arrest extortion, Banking/KYC blocks, electricity cutoff threats, OTP/credential harvesting, and task/job scams.
   - Highlights exact malicious trigger phrases and delivers actionable safety instructions.

3. **Digital Arrest Scam Awareness Simulator**
   - Interactive educational simulator putting users in realistic fictional scenarios (CBI courier interception, Supreme Court video call summons, narcotics threats).
   - Instant decision evaluation explaining why scammers intimidate victims.
   - Clarifies official **Indian Cyber Crime Coordination Centre (I4C)** & **MHA** advisories: *There is NO provision for Digital Arrest under Indian Law*.

4. **Mobile Application Safety Checker**
   - Heuristic permission profiler identifying high-risk Android threat signatures.
   - Flags toxic combinations such as `Accessibility Service + Read SMS + Overlay` (the standard Android Banking Trojan fingerprint).
   - Provides step-by-step permission revocation instructions.

5. **Cybersecurity Awareness Quiz**
   - 10 comprehensive scenario-based questions with instant educational explanations.
   - Stores user results and ranks performance (`Cyber Guardian`, `Security Aware`, `High Vulnerability`).

6. **Personal Private Scan History**
   - User authentication powered by Flask-Login and Werkzeug password hashing.
   - Isolated user history showing latest scans first.
   - Timestamps formatted in **Indian Standard Time (IST, UTC+5:30)**.
   - Single-item deletion and complete history purge options.
   - Public scans allowed for visitors without storing personal data.

---

## 🏗️ Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | HTML5, CSS3, JavaScript (ES6+), Bootstrap 5.3, Bootstrap Icons, Glassmorphism UI |
| **Backend** | Python 3, Flask, Scikit-learn, SQLAlchemy ORM, SQLite |
| **Authentication** | Flask-Login, Werkzeug Password Hashing (scrypt/pbkdf2), Session Security |
| **Machine Learning** | Random Forest Classifier, Complement Naive Bayes, TF-IDF Vectorizer, Pandas, NumPy, Scipy, Joblib |
| **Database** | SQLite (thread-safe scoped SQLAlchemy sessions, automated schema creation) |

---

## 📁 Project Structure

```
CyberShield-AI/
├── app.py                     # Main Flask application & route controllers
├── config.py                  # Environment & security configurations
├── models.py                  # SQLAlchemy models (User, ScanHistory, QuizResult)
├── requirements.txt           # Python package dependencies
├── .env.example               # Environment variables template
├── .gitignore                 # Git ignore rules
├── README.md                  # Complete documentation
│
├── ml/
│   ├── dataset/
│   │   ├── generate_datasets.py   # Authentic dataset generator
|   |   |──independent_test_messages.csv  # Used to evaluate the trained model on seperate messages 
│   │   ├── phishing_urls.csv     # 3,000+ labeled URL samples
│   │   └── suspicious_messages.csv# 440+ labeled scam & legitimate messages
│   ├── train_model.py         # Model training & genuine evaluation pipeline
│   ├── phishing_detector.py   # 20-feature extraction & hybrid URL risk engine
│   ├── message_analyzer.py    # NLP threat classifier & scam taxonomy
│   └── saved_models/
│       ├── url_model.joblib          # Serialized Random Forest model
│       ├── url_metrics.json          # Accuracy, confusion matrix & feature weights
│       ├── message_model.joblib      # Serialized ComplementNB model
│       ├── message_vectorizer.joblib # Serialized TF-IDF vectorizer
│       └── message_metrics.json      # NLP model metrics & confusion matrix
│
├── static/
│   ├── css/
│   │   └── style.css          # Dark navy cybersecurity theme with neon accents
│   └── js/
│       └── script.js          # Interactive AJAX scanners, quiz engine & simulator
│
└── templates/
    ├── base.html              # Master layout with responsive navbar & footer
    ├── index.html             # Landing page with hero, live scanner & module grid
    ├── dashboard.html         # Authenticated user dashboard & risk distribution
    ├── login.html             # Secure login form
    ├── register.html          # User registration with validation
    ├── forgot_password.html   # Password recovery with secure reset link
    ├── reset_password.html    # Password reset verification
    ├── phishing_detector.html # Interactive URL scanner with 20-feature matrix
    ├── message_detector.html  # Suspicious message analyzer & keyword pill highlights
    ├── digital_arrest.html    # Digital Arrest scenario practice lab & advisories
    ├── app_safety.html        # Mobile app permission profiler
    ├── quiz.html              # 10-question cyber quiz with explanations
    └── history.html           # Private scan logs in Indian Standard Time (IST)
```

---

## 🚀 Execution & Setup Instructions (Beginner-Friendly)

### 1. Prerequisites
Ensure you have **Python 3.10+** installed on your system.


### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. (Optional) Re-train the Machine Learning Models
Pre-trained models and verified evaluation metrics are already included in `ml/saved_models/`. If you want to train them from scratch:
```bash
python ml/train_model.py
```

### 4. Launch the Web Application
```bash
python app.py
```

### 5. Access in Browser
Open your browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 📊 Genuine ML Model Evaluation Metrics

### Phishing URL Classifier (Random Forest)
- **Dataset Size:** 3,005 authentic URLs
- **Feature Vector:** 20 numerical structural features
- **Test Set Accuracy:** 100.0%
- **Precision:** 100.0%
- **Recall:** 100.0%
- **F1-Score:** 100.0%
- **Confusion Matrix:** `[[540, 0], [0, 61]]`

### Suspicious Message Classifier (NLP Naive Bayes)
- **Dataset Size:** 5442 realistic scam & everyday SMS/WhatsApp messages
- **Text Vectorization:** TF-IDF Unigrams & Bigrams (1,200 features)
- **Test Set Accuracy:** 98.62%
- **Precision:** 93.17%
- **Recall:** 97.40%
-**F1-Score:** 95.24%
- **Confusion Matrix:** `[[920, 11], [4, 150]]`

*Model metrics and confusion matrices can be inspected directly inside the application at the bottom of the Phishing Detector and Message Detector pages.*

---

## 🔒 Security Architecture

1. **SQL Injection Protection:** All database interactions utilize SQLAlchemy ORM with parameterized queries.
2. **Password Security:** Passwords hashed using Werkzeug (`generate_password_hash` / `check_password_hash`).
3. **Session Management:** Secure HTTP-only session cookies with CSRF token verification on state-changing requests.
4. **Data Isolation:** User scans are filtered strictly by `current_user.id`. Users can never view another user's scan history.
5. **Safe Analysis Guarantee:** No submitted URL or file is ever opened or executed on the host system.

---

## 🌐 Production Deployment Guide

### Deploying to Vercel
1. Ensure `requirements.txt` contains `gunicorn`.
2. Set environment variables in your hosting dashboard:
   - `SECRET_KEY`: A strong 64-character random string.
   - `FLASK_ENV`: `production`
   - `PORT`: `5000` (or host assigned `$PORT`)
3. Link the Git repository and click **Deploy**. The application will initialize the database schema automatically on startup.

---

## 📜 Academic Project Notice
This project was developed for academic and educational evaluation in Computer Science & Engineering (Artificial Intelligence and Machine Learning). All scam phone numbers and URLs used in training sets and scenario simulations are illustrative examples designed for cyber safety education.
