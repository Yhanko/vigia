# Records what the official Python SDK sends, with its default settings.
import http.server, logging, threading

def save(name, body):
    open(f"/out/{name}", "wb").write(body)

class Capture(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Content-Type"] == "application/x-protobuf"
        save("python-" + self.path.rsplit("/", 1)[1] + ".pb", body)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.end_headers()
    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 4318), Capture)
threading.Thread(target=server.serve_forever, daemon=True).start()

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

resource = Resource.create({"service.name": "python-shop"})
traces = TracerProvider(resource=resource)
traces.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
trace.set_tracer_provider(traces)
logs = LoggerProvider(resource=resource)
logs.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter()))
log = logging.getLogger("shop")
log.addHandler(LoggingHandler(logger_provider=logs))

tracer = trace.get_tracer("shop")
with tracer.start_as_current_span("checkout", kind=trace.SpanKind.SERVER, attributes={"user.id": "u-1", "items": [1, 2]}):
    try:
        with tracer.start_as_current_span("charge card"):
            log.warning("payment refused password=hunter2")
            raise ValueError("card refused")
    except ValueError:
        pass
traces.shutdown()
logs.shutdown()
