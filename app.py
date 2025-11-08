from flask import Flask, jsonify, send_from_directory, request
from pathlib import Path
import os
import sys
import argparse
import socket
import logging

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

def create_app() -> Flask:
    app = Flask(__name__)

    # Configure JSON responses to ensure consistent content type and encoding
    app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False
    app.config['JSON_SORT_KEYS'] = False

    # Setup logging
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)

    base_dir = Path(__file__).resolve().parent

    @app.route('/')
    def serve_smoke_test():
        # Serve the smoke-test HTML file from the current directory
        filename = 'test_index.html'
        file_path = base_dir / filename
        if not file_path.is_file():
            logger.error(f"Smoke test file '{filename}' not found in {base_dir}")
            return "Smoke test file not found.", 404
        return send_from_directory(base_dir, filename)

    @app.route('/api/health')
    def health_check():
        # Return a simple JSON status for health checks
        return jsonify({"status": "ok"})

    # Placeholder for blueprint registration:
    # from yourmodule import your_blueprint
    # app.register_blueprint(your_blueprint)

    # Middleware configuration can be added here if needed

    return app

def find_free_port() -> int:
    # Find a free port by binding to port 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]

def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Host to listen on (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, help='Port to listen on (default: env PREVIEW_SERVER_PORT or PORT or random free port)')
    args = parser.parse_args()
    return args

app = create_app()

if __name__ == "__main__":
    args = parse_cli_args()

    host = args.host

    # Determine port precedence: CLI arg > PREVIEW_SERVER_PORT > PORT > random free port
    port_env_vars = ['PREVIEW_SERVER_PORT', 'PORT']
    port = args.port
    if port is None:
        for env_var in port_env_vars:
            val = os.getenv(env_var)
            if val and val.isdigit():
                port = int(val)
                break
    if port is None:
        port = find_free_port()

    logging.getLogger(__name__).info(f"Starting server on {host}:{port}")
    # Run with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)