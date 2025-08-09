from flask import Flask, request, render_template
import sys
import os

# Import the new advanced detector
from feature_extractor import AdvancedPhishingDetector

app = Flask(__name__)

# Initialize the detector
detector = AdvancedPhishingDetector()

@app.route("/", methods=["GET", "POST"])
def index():
    result_data = None
    url = ""
    
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        
        if url:
            # Add protocol if missing
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            # Get advanced prediction
            result = detector.predict(url)
            
            result_data = {
                'url': url,
                'prediction': result['prediction'],
                'confidence': f"{result['confidence']:.1%}",
                'risk_level': result['risk_level'],
                'phishing_probability': f"{result['phishing_probability']:.1%}"
            }
    
    return render_template("index.html", result=result_data, url=url)

if __name__ == "__main__":
    print("🚀 Starting Advanced Phishing Detection Web App...")
    print("📊 Training advanced ML model...")
    detector.train_model()  # Train once on startup
    print("✅ Ready! Visit http://localhost:5000")
    app.run(debug=True)
