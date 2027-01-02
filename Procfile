web: python manage.py migrate && python manage.py ensure_superuser && env MALLOC_ARENA_MAX=2 gunicorn fenrishub.wsgi:application --bind 0.0.0.0:$PORT --timeout 280
