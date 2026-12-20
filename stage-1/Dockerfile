FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
WORKDIR /srv
COPY app ./app
RUN mkdir -p /data
EXPOSE 8000
CMD ["python", "-m", "app"]
