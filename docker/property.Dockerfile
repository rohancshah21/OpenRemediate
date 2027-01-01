# Build with docker build -q -f docker/property.Dockerfile .
# Set OPENREMEDIATE_PROPERTY_IMAGE to the resulting sha256 ID for approved URL reviews.
FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN pip install --no-cache-dir hatchling==1.33.0 hatch-vcs==0.5.0 setuptools==84.2.1 wheel==0.48.0 packaging==26.4
