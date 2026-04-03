from flask import Flask, request, jsonify, make_response
from logger.logger import HoneypotLogger
import logging

# Disable default flask logging to avoid clutter
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)
logger = HoneypotLogger('HTTP_Service')

@app.before_request
def log_request_info():
    ip = request.remote_addr
    # Log the general connection details
    headers = dict(request.headers)
    method = request.method
    url = request.url
    
    data = {
        "method": method,
        "url": url,
        "headers": headers,
        "body": request.get_data(as_text=True)
    }
    logger.log_connection(ip, request.environ.get('REMOTE_PORT', 80), data)
    
    # Simple check for exploits in URL
    if 'cmd=' in url or '../' in url or 'eval(' in url or 'bash' in url:
        logger.log_payload(ip, request.environ.get('REMOTE_PORT', 80), f"Possible Exploit Attempt in URL: {url}")
        
    if request.is_json:
        logger.log_payload(ip, request.environ.get('REMOTE_PORT', 80), request.get_json())
    elif request.form:
        logger.log_payload(ip, request.environ.get('REMOTE_PORT', 80), request.form.to_dict())

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def catch_all(path):
    ip = request.remote_addr
    
    # Simulate a fake admin login page if they try to access one
    if path in ['admin', 'login', 'admin.php', 'wp-login.php']:
        if request.method == 'POST':
             # Try to capture credentials if form is submitted
             username = request.form.get('username') or request.form.get('user') or request.json.get('username', '') if request.is_json else 'unknown'
             password = request.form.get('password') or request.form.get('pass') or request.json.get('password', '') if request.is_json else 'unknown'
             logger.log_attempt(ip, username, password)
             return make_response("Invalid credentials", 401)
        
        # Fake login page
        html = """
        <html>
        <head><title>Admin Login</title></head>
        <body>
            <h2>Admin Area</h2>
            <form method="POST">
                Username: <input type="text" name="username"><br>
                Password: <input type="password" name="password"><br>
                <input type="submit" value="Login">
            </form>
        </body>
        </html>
        """
        return html

    # Default fake webserver response
    response_body = "<html><body><h1>Welcome to Nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working.</p></body></html>"
    resp = make_response(response_body, 200)
    resp.headers['Server'] = 'nginx/1.18.0 (Ubuntu)'
    return resp

def start_http_honeypot(host='0.0.0.0', port=8080):
    logger.info(f"HTTP Honeypot started on {host}:{port}")
    # Run the server. use_reloader=False prevents double starting in threads
    app.run(host=host, port=port, use_reloader=False)

if __name__ == '__main__':
    from utils.db import init_db
    init_db()
    start_http_honeypot()
