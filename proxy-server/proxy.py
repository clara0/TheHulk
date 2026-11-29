"""
  Description:
  --------------------------------

  This file is used to set up the proxy server for the Jalangi2 instrumentation. The proxy will intercept all the responses and instrument the javascript code using jalangi2. The instrumented code will be sent back to the client, while saved in the proxy server for caching. At the next time, if the response has arrived again, the proxy will directly return the instrumented code from the cache without re-instrumenting it.

  This file will be used as the addon (filter script) for the mitmdump.

  The implementation is based on https://github.com/Samsung/jalangi2/blob/master/scripts/proxy.py

  Usage:
  --------------------------------
  python3 proxy.py --conf=config.yaml

"""
import os
import sys
import time
import re
import json
import shutil
import hashlib
from logger import get_logger
from cache import Cache
from pathlib import Path
from instrumentor import Instrumentor
from utils import load_config, resolve_url_to_path
from mitmproxy import http, ctx
from mitmproxy.script import concurrent

hulk_base_dir = Path(__file__).resolve().parent.parent
logger = get_logger('Proxy')


class JalangiResponseHandler:
  """
  Description:
  --------------------------------
  This class is used to set up the proxy server for the Jalangi2 instrumentation.
  """

  def __init__(self, config):
    self.instrument_config = config['instrumentation']
    self.cache_config = config['cache']
    self.ignore = self.instrument_config['IGNORE_URLS']

    if not Path(self.cache_config['CACHE_PATH']).is_absolute():
      self.cache_config['CACHE_PATH'] = hulk_base_dir / self.cache_config['CACHE_PATH']


    self.cache = Cache(self.cache_config['CACHE_PATH'])
    self.instrumentor = Instrumentor(self.instrument_config,
                                     self.cache)

  def inject_candidate_markup(self, html, url):
    """
    Experimental injector for the controlled local test page.

    Inserts anchors before the first script in the body.
    Other sites and URLs are unchanged.
    """
    print(f"[CHAIN DEBUG] Injection called for: {url}", flush=True)

    # Only modify controlled test page
    if url != "http://127.0.0.1:8000/index.html":
        return html

    markup_path = os.environ.get("HULK_CHAIN_MARKUP_FILE")

    if not markup_path:
        return html

    path = Path(markup_path)

    if not path.is_file():
        return html

    markup = path.read_text(encoding="utf-8")

    if not markup.strip():
        return html

    # Scope this initial injector to pages whose relevant
    # scripts are located in the body.
    body_match = re.search(r"<body\b[^>]*>", html, flags=re.IGNORECASE)

    if not body_match:
        return html

    body_start = body_match.end()
    script_match = re.search(r"<script\b", html[body_start:], flags=re.IGNORECASE)

    if not script_match:
        return html

    position = body_start + script_match.start()
    return (html[:position] + "\n" + markup + "\n" + html[position:])

  def filter(self, url):
    if url in self.ignore:
      return True
    
    if self.instrument_config["IGNORE_SERVICE_WORKER"]:
      # Avoid using url.parse() for performance reasons
      if '?' in url:
        # Strip query parameters to focus on the path
        url = url.split('?', 1)[0]

      # Use a tuple of suffixes for faster checking
      service_worker_suffixes = ('sw.js', 'service-worker.js', 'serviceworker.js', 'serviceworker-kevlar-appshell.js')
      if url.endswith(service_worker_suffixes):
          return True
    
    return False
  
  def get_header_field(self, headers, header_name):
    for key in headers.keys():
      if key.lower() == header_name.lower():
        return headers[key].lower()
    return None

  def safe_get_response_text(self, flow):
    """
    Description:
    --------------------------------
    This function is used to get the text from the response. If the response is binary, it will return None.
    
    Sometimes the content has text/html type but actually is binary,
    And when trying to get the text from the response, it will raise an exception for mitmproxy.
    E.g. https://optimizationguide-pa.googleapis.com/downloads?name=1714403013&target=OPTIMIZATION_TARGET_NOTIFICATION_PERMISSION_PREDICTIONS
    """
    try:
      return flow.response.text
    except Exception as e:
      logger.warning("Failed to get text from the response (might be binary): %s", flow.request.url)
      return None

  @concurrent
  async def response(self, flow: http.HTTPFlow) -> None:
    """
    Description:
    --------------------------------
    This function is used to intercept the response from the server and instrument the javascript code using jalangi2.

    """
    
    if self.instrument_config['IGNORE_ENABLE'] == 'all':
      return
    elif self.instrument_config['IGNORE_ENABLE'] == 'true':
      if self.filter(flow.request.url):
        logger.info("Ignoring URL: %s", flow.request.url)
        return

    # Measurement
    response_arrive_time = time.time()
    response_decoded_time = 0
    cache_start_time = 0
    instrument_start_time = 0
    instrument_end_time = 0
    response_leave_time = 0

    try:
      try:
        flow.response.decode()
      except Exception as e:
        logger.warning("Failed to decode response: %s", flow.request.url)
        return

      response_decoded_time = time.time() # Measurement

      content_type = self.get_header_field(flow.response.headers, "content-type")
      short_url = len(flow.request.url) > 128 and flow.request.url[:128] + '...' or flow.request.url
      
      if content_type:
        if content_type.find('javascript') >= 0:
          # If URL ends with .json, we will not instrument it
          if flow.request.url.endswith('.json'):
            return

          logger.info("Response intercepted {JS}: %s", short_url)

          response_text = self.safe_get_response_text(flow)
          if response_text is None:
            return

          cache_start_time = time.time() # Measurement

          if content_type.find('html') >= 0:
            if flow.request.url.endswith('.json'):
                return
            logger.info("Response intercepted {HTML}: %s", short_url)
            response_text = self.safe_get_response_text(flow)
            if response_text is None:
                return
            self.cache.save_cache_file(flow.request.url, response_text, 'html', 'raw')
            # Instrument the modified HTML
            flow.response.text = self.instrumentor.instrument(flow.request.url, response_text, 'html')

          instrument_end_time = time.time() # Measurement

        if content_type.find('html') >= 0:
          # ignore favicons for now
          if flow.request.url.endswith('/favicon.ico'):
            return
          # If URL ends with .json, we will not instrument it
          if flow.request.url.endswith('.json'):
            return

          logger.info("Response intercepted {HTML}: %s", short_url)
          
          response_text = self.safe_get_response_text(flow)
          if response_text is None:
            return

          if content_type.find('html') >= 0:
            if flow.request.url.endswith('/favicon.ico'):
              return
            if flow.request.url.endswith('.json'):
              return
            logger.info("Response intercepted {HTML}: %s", short_url)
            response_text = self.safe_get_response_text(flow)
            if response_text is None:
              return
            # Inject before saving to disk
            response_text = self.inject_candidate_markup(response_text, flow.request.url)
            # Save the modified HTML as Jalangi2's input
            self.cache.save_cache_file(flow.request.url, response_text, 'html', 'raw')
            # Instrument the modified HTML
            flow.response.text = self.instrumentor.instrument(flow.request.url, response_text, 'html')

    except Exception as e:
      logger.error("Exception raised when handling %s", flow.request.url)
      logger.error(e)
      # return
      raise e
    
    response_leave_time = time.time()
    
    # Log the request process times
    logger.info(
    "Request URL: %s | Response decoded time duration: %.4f ms | Cache save time duration: %.4f ms | \
Instrumentation time duration: %.4f ms | Total processing time: %.4f ms",
    flow.request.url,
    (response_decoded_time - response_arrive_time) * 1000 if response_decoded_time > response_arrive_time else 0,
    (instrument_start_time - cache_start_time) * 1000 if instrument_start_time > cache_start_time else 0,
    (instrument_end_time - instrument_start_time) * 1000 if instrument_end_time > instrument_start_time else 0,
    (response_leave_time - response_arrive_time) * 1000
    )

addons = [
    JalangiResponseHandler(load_config('config.yaml'))
]