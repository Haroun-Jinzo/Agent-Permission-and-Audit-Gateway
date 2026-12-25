FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY demo/fake_mail ./fake_mail

RUN useradd --create-home --uid 10001 fake-mail
USER 10001:10001

EXPOSE 8081
CMD ["python", "-m", "fake_mail.server"]
