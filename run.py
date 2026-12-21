from wsgiref.simple_server import make_server
from secureshield.db import init_db
from secureshield.app import application

if __name__ == '__main__':
    init_db()
    print('SecureShield development server: http://127.0.0.1:8000')
    make_server('127.0.0.1', 8000, application).serve_forever()
