# A development example, not a production image. The mounted configuration must
# hold the add-on's settings and pass its startup checks: see "How to set a
# product up" in README.md. Not built or run when this was written.
FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml .
COPY datasette_sierra_ils_auth/ datasette_sierra_ils_auth/
COPY README.md .

# Install plugin and datasette 1.0a48
RUN uv pip install --system "datasette==1.0a48" .

EXPOSE 8001

CMD ["datasette", "--host", "0.0.0.0", "--port", "8001", "-c", "/config/datasette.yml", "--setting", "allow_signed_tokens", "off", "--setting", "default_allow_download", "off"]
