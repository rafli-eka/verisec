import os

port = os.environ.get("PORT", "10000")
bind = f"0.0.0.0:{port}"
worker_class = "gthread"
workers = 1
threads = 4
timeout = 30
accesslog = "-"
errorlog = "-"
loglevel = "info"
