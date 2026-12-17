
import streamlit as st
import joblib
from html import escape
from urllib.parse import urlparse

from feature_extraction import extract_features


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="AI-Powered Phishing Detector",
    page_icon="🛡️",
    layout="wide"
)


# ==========================================
# CUSTOM CSS
# ==========================================

st.markdown("""
<style>

.stApp {
    background-color: #081225;
    color: #ffffff;
}

.block-container {
    max-width: 1050px;
    padding-top: 30px;
    padding-bottom: 30px;
}

.header {
    text-align: center;
    padding: 25px 0 35px;
}

.header h1 {
    font-size: 40px;
    font-weight: 800;
    color: #22d3ee;
}

.panel {
    background: #111e33;
    border: 1px solid #263b55;
    border-radius: 15px;
    padding: 22px;
    margin-bottom: 20px;
}

.panel h3 {
    color: white;
}

.panel p {
    color: #a5b4c7;
}

.stTextInput input {
    background: #111e33 !important;
    color: white !important;
    border: 1px solid #22d3ee !important;
    border-radius: 10px !important;
}

.stButton button {
    width: 100%;
    height: 48px;
    background: #06b6d4;
    color: #061522;
    font-weight: bold;
    border: none;
    border-radius: 10px;
}

.stButton button:hover {
    background: #22d3ee;
    color: #061522;
}

.result {
    padding: 25px;
    border-radius: 15px;
    text-align: center;
    margin-top: 20px;
}

.danger {
    background: #451b29;
    border: 1px solid #ef4444;
}

.safe {
    background: #123a30;
    border: 1px solid #22c55e;
}

.result h2 {
    color: white;
}

.metric {
    background: #111e33;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #263b55;
    text-align: center;
}

.metric h3 {
    color: #22d3ee;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# LOAD TRAINED MODEL
# ==========================================

@st.cache_resource
def load_model():

    model = joblib.load("phishing_model.pkl")
    scaler = joblib.load("scaler.pkl")

    return model, scaler


try:
    model, scaler = load_model()

except Exception as error:
    st.error(f"Model loading error: {error}")
    st.stop()


# ==========================================
# HEADER
# ==========================================

st.markdown("""
<div class="header">
    <div style="font-size:55px;">🛡️</div>
    <h1>AI-Powered Phishing Detector</h1>
</div>
""", unsafe_allow_html=True)


# ==========================================
# URL SCANNER
# ==========================================

st.markdown("""
<div class="panel">
    <h3>🔍 Scan a Website URL</h3>
    <p>
        Enter a website URL to check for potentially
        suspicious patterns.
    </p>
</div>
""", unsafe_allow_html=True)


url = st.text_input(
    "Website URL",
    placeholder="https://example.com"
)


analyze = st.button("🔍 Analyze URL")


# ==========================================
# URL ANALYSIS
# ==========================================

if analyze:

    if not url.strip():

        st.warning("Please enter a URL first.")

    else:

        entered_url = url.strip()

        if not entered_url.startswith(("http://", "https://")):
            entered_url = "https://" + entered_url

        parsed = urlparse(entered_url)

        if not parsed.hostname:

            st.error("Please enter a valid URL.")

        else:

            try:

                # FEATURE EXTRACTION
                features = extract_features(entered_url)

                if len(features) != 22:
                    st.error("Expected 22 URL features.")
                    st.stop()

                # SCALE FEATURES
                scaled_features = scaler.transform([features])

                # MODEL PREDICTION
                prediction = model.predict(scaled_features)[0]

                probabilities = model.predict_proba(
                    scaled_features
                )[0]

                classes = list(model.classes_)

                if 0 not in classes or 1 not in classes:
                    st.error("Model labels must be 0 and 1.")
                    st.stop()

                phishing_probability = (
                    probabilities[classes.index(1)] * 100
                )

                legitimate_probability = (
                    probabilities[classes.index(0)] * 100
                )

                # ==================================
                # SCAN RESULT
                # ==================================

                st.markdown(
                    "<h2>🔐 Scan Result</h2>",
                    unsafe_allow_html=True
                )

                if prediction == 1:

                    st.markdown("""
                    <div class="result danger">
                        <div style="font-size:45px;">🚨</div>
                        <h2>Phishing Detected</h2>
                        <p>
                            Suspicious patterns were detected
                            by the machine-learning model.
                        </p>
                    </div>
                    """, unsafe_allow_html=True)

                else:

                    st.markdown("""
                    <div class="result safe">
                        <div style="font-size:45px;">✅</div>
                        <h2>Likely Legitimate</h2>
                        <p>
                            The model did not detect strong
                            phishing patterns in this URL.
                        </p>
                    </div>
                    """, unsafe_allow_html=True)

                # ==================================
                # PREDICTION OVERVIEW
                # ==================================

                st.markdown(
                    "<h2>📊 Prediction Overview</h2>",
                    unsafe_allow_html=True
                )

                risk = (
                    "HIGH" if phishing_probability >= 70
                    else "MEDIUM" if phishing_probability >= 40
                    else "LOW"
                )

                col1, col2, col3 = st.columns(3)

                with col1:

                    st.markdown(f"""
                    <div class="metric">
                        <p>Phishing Probability</p>
                        <h3>{phishing_probability:.2f}%</h3>
                    </div>
                    """, unsafe_allow_html=True)

                with col2:

                    st.markdown(f"""
                    <div class="metric">
                        <p>Legitimate Probability</p>
                        <h3>{legitimate_probability:.2f}%</h3>
                    </div>
                    """, unsafe_allow_html=True)

                with col3:

                    st.markdown(f"""
                    <div class="metric">
                        <p>Risk Level</p>
                        <h3>{risk}</h3>
                    </div>
                    """, unsafe_allow_html=True)

                st.write("")

                st.progress(
                    int(round(phishing_probability))
                )

                

            except Exception as error:

                st.error(f"Analysis error: {error}")
