FROM python:3.13-slim
LABEL org.opencontainers.image.source="https://github.com/GSSantana129/webcheck" \
      org.opencontainers.image.description="Check-up de segurança não destrutivo para o seu próprio site" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
COPY pyproject.toml README.md ./
COPY webcheck ./webcheck
RUN pip install --no-cache-dir . && useradd --create-home webcheck
USER webcheck
WORKDIR /relatorios
ENTRYPOINT ["webcheck"]
CMD ["--help"]
