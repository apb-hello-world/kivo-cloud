FROM python:3.13-slim
RUN pip install --no-cache-dir 'gunicorn==26.2.0' && mkdir /data && chown 10001:10001 /data
WORKDIR /app
COPY cloud.py .
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["sh","-ec","umask 077 && python cloud.py init && exec gunicorn --bind 0.0.0.0:8080 --workers 2 --timeout 90 --worker-tmp-dir /tmp cloud:app"]
