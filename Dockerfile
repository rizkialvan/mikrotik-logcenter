FROM python:3.13-alpine

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    WEB_PORT=8098 \
    SYSLOG_PORT=5514 \
    DB_PATH=/data/logcenter.db

RUN addgroup -g 10001 -S app && adduser -u 10001 -S -G app -H -s /sbin/nologin app \
 && mkdir -p /data && chown 10001:10001 /data

WORKDIR /app
COPY app.py /app/app.py

USER 10001:10001
EXPOSE 8098 5514/tcp 5514/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('WEB_PORT','8098'), timeout=3).read()"]

CMD ["python", "-u", "/app/app.py"]