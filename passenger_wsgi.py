# Ficheiro necessário para Hostinger Shared Hosting (Passenger WSGI)
from app import app as application

if __name__ == '__main__':
    application.run()
