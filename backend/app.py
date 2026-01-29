from flask import Flask
import threading
from socketio_instance import socketio
from packet_sniffer import start_sniffing

app = Flask(__name__)
socketio.init_app(app)

@app.route("/")
def home():
    return "Zero Trust Security Engine Running"

if __name__ == "__main__":
    sniff_thread = threading.Thread(target=start_sniffing)
    sniff_thread.daemon = True
    sniff_thread.start()

    # ✅ IMPORTANT: use allow_unsafe_werkzeug
    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        allow_unsafe_werkzeug=True
    )
