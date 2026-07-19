#!/usr/bin/env python3
import json
import logging
import os
from bottle import Bottle, run, request, response, HTTPResponse
from ayson_v1_1 import Resolver, ResolveError, CaptchaRequired, APP_NAME, VERSION

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(APP_NAME)
app = Bottle()

@app.hook('after_request')
def enable_cors():
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    response.headers['Access-Control-Allow-Headers'] = 'Origin, Accept, Content-Type'

@app.route('/', method='GET')
def index():
    return {
        "service": APP_NAME,
        "version": VERSION,
        "status": "running",
        "endpoints": {"/resolve": "POST - JSON body: {'url': 'https://...'}"}
    }

@app.route('/resolve', method='POST')
def resolve():
    try:
        raw_body = request.body.read().decode('utf-8')
        if not raw_body:
            return HTTPResponse(
                body=json.dumps({"success": False, "error": "invalid_request", "message": "Body boş."}),
                status=400,
                headers={'Content-Type': 'application/json'}
            )
        data = json.loads(raw_body)
        url = data.get('url', '').strip()
        if not url:
            return HTTPResponse(
                body=json.dumps({"success": False, "error": "empty_url", "message": "URL gir."}),
                status=400,
                headers={'Content-Type': 'application/json'}
            )
        timeout = data.get('timeout', 30)
        verbose = data.get('verbose', False)
        logger.info(f"Çözülüyor: {url}")
        resolver = Resolver(timeout=timeout, verbose=verbose)
        final_url, info = resolver.resolve(url, follow_final=True)
        logger.info(f"Başarılı: {url} -> {final_url}")
        return {"success": True, "final_url": final_url, "info": info}
    except CaptchaRequired as e:
        return HTTPResponse(
            body=json.dumps({"success": False, "error": "captcha_required", "message": str(e)}),
            status=400,
            headers={'Content-Type': 'application/json'}
        )
    except ResolveError as e:
        return HTTPResponse(
            body=json.dumps({"success": False, "error": "resolve_failed", "message": str(e)}),
            status=400,
            headers={'Content-Type': 'application/json'}
        )
    except Exception as e:
        logger.error(f"Sunucu hatası: {url} - {e}", exc_info=True)
        return HTTPResponse(
            body=json.dumps({"success": False, "error": "internal_error", "message": str(e)}),
            status=500,
            headers={'Content-Type': 'application/json'}
        )

@app.route('/health', method='GET')
def health():
    return {"status": "ok"}

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    run(app, host='0.0.0.0', port=port, debug=False)
