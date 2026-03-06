from flask import Flask, request, jsonify
from flask_cors import CORS
import jwt, datetime
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = 'lab_exam_2026_key'

users_db = {}
leaderboard = []

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({"message": "Enter credentials"}), 400

    if username not in users_db:
        users_db[username] = generate_password_hash(password)

    if check_password_hash(users_db[username], password):
        expiry = datetime.datetime.utcnow() + datetime.timedelta(minutes=1)
        token = jwt.encode({
            "user": username,
            "exp": expiry
        }, app.config['SECRET_KEY'], algorithm="HS256")

        return jsonify({
            "success": True,
            "token": token,
            "user": username,
            "expires_in": 60
        })

    return jsonify({"success": False, "message": "Wrong Password"}), 401

@app.route('/submit', methods=['POST'])
def submit():
    auth_header = request.headers.get('Authorization')
    if not auth_header:
        return jsonify({"message": "No Token Provided"}), 401

    try:
        token = auth_header.split(" ")[1]
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
        username = decoded['user']

        data = request.get_json()
        score = len(data.get('answer', "")) * 10
        leaderboard.append({"user": username, "score": score})
        sorted_board = sorted(leaderboard, key=lambda x: x['score'], reverse=True)

        return jsonify({"message": "Success", "leaderboard": sorted_board[:5]})

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token Expired!"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid/Tampered Token!"}), 401

if __name__ == '__main__':
    app.run(debug=True, port=5000)