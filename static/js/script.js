/**
 * CyberShield AI - Intelligent Digital Safety Companion
 * Interactive Frontend Controller (AJAX scanning, quiz engine, simulators, UI animations)
 */

document.addEventListener('DOMContentLoaded', () => {
    initFlashAlerts();
    initQuizEngine();
    initDigitalArrestSimulator();
    initAjaxURLScanner();
    initAjaxMessageScanner();
});

/* Flash Alerts Auto-Dismiss */
function initFlashAlerts() {
    setTimeout(() => {
        const alerts = document.querySelectorAll('.alert-cyber');
        alerts.forEach(alert => {
            alert.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
            alert.style.opacity = '0';
            alert.style.transform = 'translateY(-10px)';
            setTimeout(() => alert.remove(), 600);
        });
    }, 6000);
}

/* AJAX Phishing URL Scanner */
function initAjaxURLScanner() {
    const scanBtn = document.getElementById('btn-ajax-url-scan');
    const urlInput = document.getElementById('ajax-url-input');
    const resultsContainer = document.getElementById('url-results-container');
    const loadingState = document.getElementById('url-loading-state');

    if (!scanBtn || !urlInput) return;

    scanBtn.addEventListener('click', async (e) => {
        e.preventDefault();
        const rawUrl = urlInput.value.trim();
        if (!rawUrl) {
            alert('Please enter a website link to check.');
            return;
        }

        // Show loading state
        if (loadingState) loadingState.classList.remove('d-none');
        if (resultsContainer) resultsContainer.classList.add('d-none');
        scanBtn.disabled = true;
        scanBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span> Checking Website Safety...';

        try {
            const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
            const response = await fetch('/api/analyze-url', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': csrfToken
                },
                body: JSON.stringify({ url: rawUrl, csrf_token: csrfToken })
            });

            const data = await response.json();
            if (data.error) {
                alert(data.error);
                return;
            }

            renderURLResults(data);
        } catch (err) {
            console.error('URL analysis failed:', err);
            alert('Could not check the website due to a network error. Please try again.');
        } finally {
            if (loadingState) loadingState.classList.add('d-none');
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<i class="bi bi-shield-check me-2"></i> Check Website Safety';
        }
    });
}

function renderURLResults(data) {
    const container = document.getElementById('url-results-container');
    if (!container) return;

    // Set Risk Score & Colors
    const scoreVal = document.getElementById('res-risk-score');
    const categoryBadge = document.getElementById('res-risk-badge');
    const circle = document.getElementById('res-risk-circle');
    const urlDisplay = document.getElementById('res-analyzed-url');
    const mlProb = document.getElementById('res-ml-prob');
    const indicatorsList = document.getElementById('res-indicators-list');
    const recsList = document.getElementById('res-recommendations-list');
    const historyBanner = document.getElementById('res-history-banner');

    if (scoreVal) scoreVal.textContent = data.risk_score;
    if (urlDisplay) urlDisplay.textContent = data.url;
    if (mlProb) mlProb.textContent = `${data.ml_probability}% AI Risk Likelihood`;

    // Category Badge
    if (categoryBadge) {
        categoryBadge.className = `badge badge-cyber badge-cyber-${data.badge_color}`;
        categoryBadge.textContent = `${data.risk_category} RISK`;
    }

    // Circle Meter Class
    if (circle) {
        circle.className = `risk-circle risk-${data.risk_category.toLowerCase()}`;
    }

    // Indicators
    if (indicatorsList) {
        indicatorsList.innerHTML = '';
        if (data.indicators && data.indicators.length > 0) {
            data.indicators.forEach(ind => {
                const li = document.createElement('div');
                li.className = 'cyber-card mb-2 p-3';
                li.innerHTML = `
                    <div class="d-flex align-items-center justify-content-between mb-1">
                        <strong class="text-${ind.type === 'danger' ? 'danger' : (ind.type === 'warning' ? 'warning' : 'success')}">
                            <i class="bi ${ind.type === 'danger' ? 'bi-exclamation-octagon-fill' : (ind.type === 'warning' ? 'bi-exclamation-triangle-fill' : 'bi-check-circle-fill')} me-2"></i>
                            ${ind.title}
                        </strong>
                        <span class="badge bg-dark border border-secondary text-white">${ind.type.toUpperCase()}</span>
                    </div>
                    <div class="small text-white">${ind.description}</div>
                `;
                indicatorsList.appendChild(li);
            });
        }
    }

    // Recommendations
    if (recsList) {
        recsList.innerHTML = '';
        if (data.recommendations && data.recommendations.length > 0) {
            data.recommendations.forEach(rec => {
                const li = document.createElement('li');
                li.className = 'mb-2 text-white';
                li.innerHTML = `<i class="bi bi-shield-fill-check text-cyan me-2"></i> ${rec}`;
                recsList.appendChild(li);
            });
        }
    }

    // Save history banner
    if (historyBanner) {
        if (data.saved_to_history) {
            historyBanner.innerHTML = '<i class="bi bi-cloud-check text-success me-1"></i> Check saved to your personal history.';
            historyBanner.className = 'small text-success mt-2 fw-semibold';
        } else {
            historyBanner.innerHTML = '<i class="bi bi-info-circle me-1"></i> Visitor check. <a href="/login" class="text-cyan fw-bold">Log in</a> to keep your private check history.';
            historyBanner.className = 'small text-white mt-2';
        }
    }

    container.classList.remove('d-none');
    container.scrollIntoView({ behavior: 'smooth' });
}

/* AJAX Suspicious Message Scanner */
function initAjaxMessageScanner() {
    const scanBtn = document.getElementById('btn-ajax-msg-scan');
    const msgInput = document.getElementById('ajax-msg-input');
    const resultsContainer = document.getElementById('msg-results-container');
    const loadingState = document.getElementById('msg-loading-state');

    if (!scanBtn || !msgInput) return;

    scanBtn.addEventListener('click', async (e) => {
        e.preventDefault();
        const text = msgInput.value.trim();
        if (!text) {
            alert('Please paste or type a message to check.');
            return;
        }

        if (loadingState) loadingState.classList.remove('d-none');
        if (resultsContainer) resultsContainer.classList.add('d-none');
        scanBtn.disabled = true;
        scanBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span> Checking Message for Scams...';

        try {
            const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
            const response = await fetch('/api/analyze-message', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': csrfToken
                },
                body: JSON.stringify({ message: text, csrf_token: csrfToken })
            });

            const data = await response.json();
            if (data.error) {
                alert(data.error);
                return;
            }

            renderMessageResults(data);
        } catch (err) {
            console.error('Message analysis error:', err);
            alert('Error checking the message. Please try again.');
        } finally {
            if (loadingState) loadingState.classList.add('d-none');
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<i class="bi bi-search me-2"></i> Check Message Safety';
        }
    });
}

function renderMessageResults(data) {
    const container = document.getElementById('msg-results-container');
    if (!container) return;

    const scoreVal = document.getElementById('msg-res-score');
    const badge = document.getElementById('msg-res-badge');
    const circle = document.getElementById('msg-res-circle');
    const summary = document.getElementById('msg-res-summary');
    const phrasesContainer = document.getElementById('msg-res-phrases');
    const categoriesList = document.getElementById('msg-res-categories');
    const recsList = document.getElementById('msg-res-recs');
    const nlpProb = document.getElementById('msg-res-nlp-prob');
    const historyBanner = document.getElementById('msg-res-history-banner');

    if (scoreVal) scoreVal.textContent = data.risk_score;
    if (summary) summary.textContent = data.summary;
    if (nlpProb) nlpProb.textContent = `${data.nlp_probability}% AI Scam Likelihood`;

    if (badge) {
        badge.className = `badge badge-cyber badge-cyber-${data.badge_color}`;
        badge.textContent = `${data.risk_category} RISK`;
    }

    if (circle) {
        circle.className = `risk-circle risk-${data.risk_category.toLowerCase()}`;
    }

    // Highlighted phrases
    if (phrasesContainer) {
        phrasesContainer.innerHTML = '';
        if (data.matched_phrases && data.matched_phrases.length > 0) {
            data.matched_phrases.forEach(phrase => {
                const span = document.createElement('span');
                span.className = 'suspicious-keyword-pill';
                span.textContent = phrase;
                phrasesContainer.appendChild(span);
            });
        } else {
            phrasesContainer.innerHTML = '<span class="text-white small">No suspicious scam words found.</span>';
        }
    }

    // Categories
    if (categoriesList) {
        categoriesList.innerHTML = '';
        if (data.detected_categories && data.detected_categories.length > 0) {
            data.detected_categories.forEach(cat => {
                const card = document.createElement('div');
                card.className = 'cyber-card mb-2 p-3';
                card.innerHTML = `
                    <div class="d-flex justify-content-between align-items-center mb-1">
                        <strong class="text-warning"><i class="bi bi-shield-slash-fill me-2"></i> ${cat.name}</strong>
                        <span class="badge bg-danger">Danger Level ${cat.severity}/100</span>
                    </div>
                    <div class="small text-white">${cat.explanation}</div>
                `;
                categoriesList.appendChild(card);
            });
        }
    }

    // Recommendations
    if (recsList) {
        recsList.innerHTML = '';
        data.recommendations.forEach(rec => {
            const li = document.createElement('li');
            li.className = 'mb-2 text-white';
            li.innerHTML = `<i class="bi bi-shield-exclamation text-warning me-2"></i> ${rec}`;
            recsList.appendChild(li);
        });
    }

    if (historyBanner) {
        if (data.saved_to_history) {
            historyBanner.innerHTML = '<i class="bi bi-cloud-check text-success me-1"></i> Check saved to your personal history.';
            historyBanner.className = 'small text-success mt-2 fw-semibold';
        } else {
            historyBanner.innerHTML = '<i class="bi bi-info-circle me-1"></i> Visitor check. <a href="/login" class="text-cyan fw-bold">Log in</a> to keep your private check history.';
            historyBanner.className = 'small text-white mt-2';
        }
    }

    container.classList.remove('d-none');
    container.scrollIntoView({ behavior: 'smooth' });
}

/* =========================================================================
   Interactive Digital Arrest Simulator
   ========================================================================= */
const arrestScenarios = [
    {
        id: 1,
        title: "The Fake Police Parcel Call",
        callerId: "Fake Police Video Call (WhatsApp)",
        context: "You receive an urgent phone call. A person claiming to be a police officer says an international parcel containing illegal items and fake IDs was registered under your Aadhaar number.",
        threatText: "'An arrest warrant has been approved against you. You are now placed under Digital Arrest. You must not hang up this video call or tell anyone. To prevent an immediate police raid at your home, send Rs 98,000 to this official RBI account to verify your innocence.'",
        options: [
            {
                text: "Send the Rs 98,000 immediately to the account to avoid trouble.",
                isCorrect: false,
                feedback: "DANGEROUS MISTAKE! You will lose your money. The Reserve Bank of India (RBI) and real police NEVER ask citizens to transfer money to prove their innocence."
            },
            {
                text: "Hang up immediately, block the caller, and report to Cyber Crime Helpline 1930.",
                isCorrect: true,
                feedback: "EXCELLENT! This is the 100% correct action. Indian Law and police have NO concept of 'Digital Arrest'. Real police never arrest people on video calls."
            },
            {
                text: "Argue with the caller to lower the amount to Rs 20,000.",
                isCorrect: false,
                feedback: "WRONG! Arguing proves that you are scared. Scammers will only threaten you more aggressively to force you to pay."
            }
        ]
    },
    {
        id: 2,
        title: "The Fake Supreme Court Video Summons",
        callerId: "Fake Investigation Officer (Skype Call)",
        context: "You receive a message with a letter showing official government logos and a fake judge's signature, claiming you are involved in a massive money laundering crime.",
        threatText: "'Join an urgent video conference on Skype within 15 minutes. Show your face on camera and provide your full bank account numbers and savings details for inspection.'",
        options: [
            {
                text: "Join the video call to explain yourself and show your bank statements.",
                isCorrect: false,
                feedback: "DANGEROUS! Scammers set up fake police backgrounds and fake uniforms. Showing your bank statements helps them calculate how much money they can steal from you."
            },
            {
                text: "Disconnect immediately, ignore the threats, and call cybercrime helpline 1930.",
                isCorrect: true,
                feedback: "CORRECT! The Supreme Court and police never conduct trials or interrogations on Skype or WhatsApp. Any video call demanding money or bank details is 100% fake."
            },
            {
                text: "Panic and delete your phone accounts without telling anyone.",
                isCorrect: false,
                feedback: "DO NOT SUFFER IN SILENCE! Scammers want to isolate you from your family. Talk to your family, report it to the local police, and dial 1930 right away."
            }
        ]
    }
];

function initDigitalArrestSimulator() {
    const container = document.getElementById('arrest-simulator-container');
    if (!container) return;

    let currentIdx = 0;

    function renderScenario(idx) {
        const item = arrestScenarios[idx];
        container.innerHTML = `
            <div class="cyber-card p-4 border-danger">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <span class="badge badge-cyber badge-cyber-danger">Practice Scenario ${idx + 1} of ${arrestScenarios.length}</span>
                    <span class="badge bg-dark border border-secondary text-white">Interactive Practice</span>
                </div>
                <h4 class="text-white mb-2">${item.title}</h4>
                <div class="alert-cyber alert-cyber-warning mb-3">
                    <div class="fw-bold mb-1 text-white"><i class="bi bi-telephone-x-fill me-2"></i> Caller: ${item.callerId}</div>
                    <div class="small text-white">${item.context}</div>
                </div>
                <div class="cyber-terminal mb-4 p-3 border-danger">
                    <div class="text-danger fw-bold mb-1"><i class="bi bi-shield-slash me-2"></i> What the Scammer Says:</div>
                    <em class="text-white">${item.threatText}</em>
                </div>

                <h6 class="text-cyan mb-3 fw-bold">What would you do? Choose the safest response:</h6>
                <div class="d-grid gap-2 mb-3" id="sim-options-list">
                    ${item.options.map((opt, i) => `
                        <button class="btn btn-cyber-outline text-start p-3 sim-opt-btn text-white" data-index="${i}">
                            <i class="bi bi-circle me-2 text-cyan"></i> ${opt.text}
                        </button>
                    `).join('')}
                </div>

                <div id="sim-feedback-box" class="d-none"></div>

                <div class="d-flex justify-content-between mt-4">
                    <button class="btn btn-sm btn-outline-secondary text-white" id="sim-prev-btn" ${idx === 0 ? 'disabled' : ''}>Previous Scenario</button>
                    <button class="btn btn-sm btn-cyber-primary" id="sim-next-btn" ${idx === arrestScenarios.length - 1 ? 'disabled' : ''}>Next Scenario <i class="bi bi-arrow-right"></i></button>
                </div>
            </div>
        `;

        // Add option listeners
        const optBtns = container.querySelectorAll('.sim-opt-btn');
        const feedbackBox = container.querySelector('#sim-feedback-box');

        optBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const chosenIdx = parseInt(btn.getAttribute('data-index'));
                const chosenOpt = item.options[chosenIdx];

                optBtns.forEach(b => b.disabled = true);

                if (chosenOpt.isCorrect) {
                    btn.classList.remove('btn-cyber-outline');
                    btn.classList.add('btn-success');
                    feedbackBox.className = 'alert-cyber alert-cyber-success mt-3';
                    feedbackBox.innerHTML = `<strong class="text-white"><i class="bi bi-check-circle-fill me-2"></i> Correct Decision!</strong><div class="mt-1 text-white">${chosenOpt.feedback}</div>`;
                } else {
                    btn.classList.remove('btn-cyber-outline');
                    btn.classList.add('btn-danger');
                    feedbackBox.className = 'alert-cyber alert-cyber-danger mt-3';
                    feedbackBox.innerHTML = `<strong class="text-white"><i class="bi bi-x-octagon-fill me-2"></i> Dangerous Choice!</strong><div class="mt-1 text-white">${chosenOpt.feedback}</div>`;
                }
                feedbackBox.classList.remove('d-none');
            });
        });

        const prevBtn = container.querySelector('#sim-prev-btn');
        const nextBtn = container.querySelector('#sim-next-btn');
        if (prevBtn) prevBtn.addEventListener('click', () => { if (currentIdx > 0) { currentIdx--; renderScenario(currentIdx); } });
        if (nextBtn) nextBtn.addEventListener('click', () => { if (currentIdx < arrestScenarios.length - 1) { currentIdx++; renderScenario(currentIdx); } });
    }

    renderScenario(currentIdx);
}

/* =========================================================================
   Interactive Cybersecurity Awareness Quiz Engine
   ========================================================================= */
const quizQuestions = [
    {
        q: "Under Indian Law, is there any legal process called 'Digital Arrest' conducted over video calls?",
        options: [
            "Yes, police can interrogate you on video calls within 24 hours.",
            "No. There is NO legal concept of 'Digital Arrest'. It is a 100% fake scam.",
            "Yes, but only if you refuse to pay an RBI security deposit.",
            "Yes, only the High Court can order it on Skype."
        ],
        correct: 1,
        explanation: "Government authorities and police have repeatedly confirmed: Real police NEVER arrest anyone over video calls. Digital Arrest is completely fake."
    },
    {
        q: "You get a text message saying: 'Your electricity will be cut off tonight at 9:30 PM due to an unpaid bill. Call this mobile number now.' What should you do?",
        options: [
            "Call the mobile number immediately to prevent power cutoff.",
            "Do not call. Check your real electricity bill on the official company website or app.",
            "Send Rs 100 to the phone number to test it.",
            "Forward the message to your family group for payment."
        ],
        correct: 1,
        explanation: "Electricity companies never send warnings from personal mobile numbers demanding immediate calls. Always check with the official electricity provider."
    },
    {
        q: "Why is the web link 'http://sbi.co.in.fake-bank-login.xyz/login' dangerous?",
        options: [
            "The real website is 'fake-bank-login.xyz'. The bank name is just placed in front to deceive you.",
            "It is safe because the bank name appears at the beginning.",
            "It has the word 'login' which means it is secure.",
            "It is protected by bank security."
        ],
        correct: 0,
        explanation: "Web addresses are read from right to left before the first slash. Scammers add trusted names at the start to trick you into visiting their fake website."
    },
    {
        q: "Someone calls claiming to be your bank manager and asks for your 6-digit OTP to unblock your card. What should you do?",
        options: [
            "Share the OTP immediately so your card is not blocked.",
            "Hang up immediately. Real bank staff will NEVER ask for your OTP, PIN, or CVV.",
            "Give only the first 3 numbers of your OTP.",
            "Give your online banking password instead."
        ],
        correct: 1,
        explanation: "An OTP is a secret one-time code to approve payments or logins. Bank employees will NEVER ask you for it."
    },
    {
        q: "An app asks for permission to read all your SMS messages and use Accessibility Service. Why is this dangerous?",
        options: [
            "It is normal for simple apps like wallpapers.",
            "Fake banking apps use these permissions to steal your OTPs and control your screen.",
            "It is required for normal phone system updates.",
            "It helps your battery last longer."
        ],
        correct: 1,
        explanation: "These permissions allow an app to read private SMS texts (including OTPs) and tap on your screen without your knowledge."
    },
    {
        q: "What is the official National Cyber Crime helpline number in India?",
        options: [
            "100",
            "1930",
            "1091",
            "1800-111-222"
        ],
        correct: 1,
        explanation: "1930 is the official government helpline for reporting cyber fraud, managed by the Indian Cyber Crime Coordination Centre."
    },
    {
        q: "A message offers 'Earn Rs 5,000 every day just by liking YouTube videos and rating hotels'. What type of scam is this?",
        options: [
            "A genuine part-time online job.",
            "A fake job scam where scammers pay a small amount first to gain trust, then steal large sums.",
            "An official Google promotion.",
            "A safe online business opportunity."
        ],
        correct: 1,
        explanation: "Scammers give small payments initially to build trust, then demand thousands of rupees for 'special tasks' and disappear with your money."
    },
    {
        q: "Why should you avoid doing online banking or entering passwords on free public Wi-Fi?",
        options: [
            "Public Wi-Fi will instantly wipe your phone.",
            "Others on the same unencrypted network can see your data and steal passwords.",
            "Public Wi-Fi charges secret fees to your phone.",
            "It damages your device battery."
        ],
        correct: 1,
        explanation: "Unprotected public Wi-Fi networks allow hackers on the same network to intercept unencrypted information."
    },
    {
        q: "Which of the following is the best way to create a strong password?",
        options: [
            "Use 'Password123' on all websites so it is easy to remember.",
            "Use a long, unique phrase of multiple random words with numbers and symbols, different for each account.",
            "Use your pet's name and birthday.",
            "Change only the last number every month."
        ],
        correct: 1,
        explanation: "Using long, unique passwords for every account prevents hackers from breaking into all your accounts if one password is leaked."
    },
    {
        q: "What is the main purpose of Google Play Protect on Android phones?",
        options: [
            "It scans installed apps to detect and block harmful apps and malware.",
            "It makes mobile games run faster.",
            "It automatically pays your monthly subscriptions.",
            "It removes the need to lock your phone."
        ],
        correct: 0,
        explanation: "Google Play Protect regularly checks your phone for harmful apps to keep your device safe."
    }
];

function initQuizEngine() {
    const quizContainer = document.getElementById('quiz-app-container');
    if (!quizContainer) return;

    let currentQ = 0;
    let score = 0;

    function renderQuestion(idx) {
        const qData = quizQuestions[idx];
        quizContainer.innerHTML = `
            <div class="cyber-card p-4">
                <div class="d-flex justify-content-between align-items-center mb-3">
                    <span class="badge badge-cyber badge-cyber-info">Question ${idx + 1} of ${quizQuestions.length}</span>
                    <span class="small text-white fw-semibold">Current Score: ${score} / ${idx}</span>
                </div>
                <div class="progress mb-4" style="height: 6px; background: rgba(255,255,255,0.12);">
                    <div class="progress-bar bg-cyan" style="width: ${((idx) / quizQuestions.length) * 100}%"></div>
                </div>

                <h5 class="text-white mb-4 lh-base">${qData.q}</h5>

                <div class="d-grid gap-3 mb-4" id="quiz-options">
                    ${qData.options.map((opt, i) => `
                        <button class="btn btn-cyber-outline text-start p-3 quiz-opt-btn text-white" data-opt="${i}">
                            <span class="badge bg-dark border border-secondary text-cyan me-2">${String.fromCharCode(65 + i)}</span>
                            ${opt}
                        </button>
                    `).join('')}
                </div>

                <div id="quiz-feedback" class="d-none mb-4"></div>

                <div class="d-flex justify-content-end">
                    <button class="btn btn-cyber-primary d-none" id="quiz-next-btn">
                        ${idx === quizQuestions.length - 1 ? 'Finish & See Your Score' : 'Next Question'} <i class="bi bi-arrow-right"></i>
                    </button>
                </div>
            </div>
        `;

        const optBtns = quizContainer.querySelectorAll('.quiz-opt-btn');
        const feedback = quizContainer.querySelector('#quiz-feedback');
        const nextBtn = quizContainer.querySelector('#quiz-next-btn');

        optBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const selected = parseInt(btn.getAttribute('data-opt'));
                optBtns.forEach(b => b.disabled = true);

                const isCorrect = (selected === qData.correct);
                if (isCorrect) {
                    score++;
                    btn.classList.remove('btn-cyber-outline');
                    btn.classList.add('btn-success');
                    feedback.className = 'alert-cyber alert-cyber-success';
                    feedback.innerHTML = `<strong class="text-white"><i class="bi bi-check-circle-fill me-2"></i> Correct!</strong><div class="mt-1 small text-white">${qData.explanation}</div>`;
                } else {
                    btn.classList.remove('btn-cyber-outline');
                    btn.classList.add('btn-danger');
                    // Highlight correct answer
                    optBtns[qData.correct].classList.remove('btn-cyber-outline');
                    optBtns[qData.correct].classList.add('btn-success');
                    feedback.className = 'alert-cyber alert-cyber-danger';
                    feedback.innerHTML = `<strong class="text-white"><i class="bi bi-x-circle-fill me-2"></i> Not Quite Right!</strong><div class="mt-1 small text-white">${qData.explanation}</div>`;
                }

                feedback.classList.remove('d-none');
                nextBtn.classList.remove('d-none');
            });
        });

        nextBtn.addEventListener('click', () => {
            if (currentQ < quizQuestions.length - 1) {
                currentQ++;
                renderQuestion(currentQ);
            } else {
                finishQuiz();
            }
        });
    }

    async function finishQuiz() {
        const percentage = Math.round((score / quizQuestions.length) * 100);
        let category = "Cyber Safety Expert";
        let badgeColor = "success";
        if (percentage < 50) {
            category = "Needs More Safety Awareness";
            badgeColor = "danger";
        } else if (percentage < 80) {
            category = "Good Safety Awareness";
            badgeColor = "warning";
        }

        // Send score to backend
        let savedNotice = '';
        try {
            const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
            const res = await fetch('/quiz/submit', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRFToken': csrfToken
                },
                body: JSON.stringify({ score: score, total: quizQuestions.length, csrf_token: csrfToken })
            });
            const data = await res.json();
            if (data.saved) {
                savedNotice = '<div class="alert-cyber alert-cyber-success mt-3 small text-white"><i class="bi bi-check-circle me-1"></i> Your quiz score has been saved to your profile dashboard!</div>';
            } else {
                savedNotice = '<div class="alert-cyber alert-cyber-info mt-3 small text-white"><i class="bi bi-info-circle me-1"></i> You took this quiz as a visitor. <a href="/login" class="text-cyan fw-bold">Log in</a> to keep your permanent quiz scores!</div>';
            }
        } catch (e) {
            console.error('Quiz submit error:', e);
        }

        quizContainer.innerHTML = `
            <div class="cyber-card p-5 text-center">
                <div class="mb-3">
                    <div class="risk-circle risk-${badgeColor === 'danger' ? 'high' : (badgeColor === 'warning' ? 'medium' : 'low')} mx-auto">
                        <div class="risk-circle-inner">
                            <span class="risk-score-value">${score}/${quizQuestions.length}</span>
                            <span class="risk-score-label">${percentage}% Score</span>
                        </div>
                    </div>
                </div>
                <h3 class="text-white mt-3 mb-2">Quiz Finished!</h3>
                <div class="mb-3">
                    <span class="badge badge-cyber badge-cyber-${badgeColor} fs-6 px-3 py-2">${category}</span>
                </div>
                <p class="text-white max-w-md mx-auto">
                    ${percentage >= 80 
                        ? 'Great job! You have strong awareness of phishing tricks, harmful apps, and digital arrest scams.' 
                        : (percentage >= 50 
                            ? 'Good effort! You understand the main security basics. Reviewing common scam tricks will make you even safer online.' 
                            : 'Be careful! Scammers use these exact tricks to steal money. Check our awareness guides to learn how to stay protected.')}
                </p>

                ${savedNotice}

                <div class="mt-4 d-flex justify-content-center gap-3">
                    <button class="btn btn-cyber-outline text-white" id="quiz-restart-btn"><i class="bi bi-arrow-repeat me-2"></i> Retake Quiz</button>
                    <a href="/phishing-detector" class="btn btn-cyber-primary"><i class="bi bi-shield-check me-2"></i> Try URL Checker</a>
                </div>
            </div>
        `;

        document.getElementById('quiz-restart-btn')?.addEventListener('click', () => {
            currentQ = 0;
            score = 0;
            renderQuestion(0);
        });
    }

    renderQuestion(0);
}
