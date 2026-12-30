// Records what the official JavaScript SDK sends, with its default settings.
const fs = require('fs'), http = require('http');
const server = http.createServer((req, res) => {
  const parts = [];
  req.on('data', (d) => parts.push(d));
  req.on('end', () => {
    if (req.headers['content-type'] !== 'application/json') throw new Error(req.headers['content-type']);
    fs.writeFileSync(`/out/node-${req.url.split('/').pop()}.json`, Buffer.concat(parts));
    res.writeHead(200, { 'content-type': 'application/json' }).end('{}');
  });
});
server.listen(4318, async () => {
  const { trace, context, SpanKind, SpanStatusCode } = require('@opentelemetry/api');
  const { NodeTracerProvider, BatchSpanProcessor } = require('@opentelemetry/sdk-trace-node');
  const { LoggerProvider, BatchLogRecordProcessor } = require('@opentelemetry/sdk-logs');
  const { OTLPTraceExporter } = require('@opentelemetry/exporter-trace-otlp-http');
  const { OTLPLogExporter } = require('@opentelemetry/exporter-logs-otlp-http');
  const { resourceFromAttributes } = require('@opentelemetry/resources');
  const resource = resourceFromAttributes({ 'service.name': 'node-web' });
  const traces = new NodeTracerProvider({ resource, spanProcessors: [new BatchSpanProcessor(new OTLPTraceExporter())] });
  traces.register();
  const logs = new LoggerProvider({ resource, processors: [new BatchLogRecordProcessor({ exporter: new OTLPLogExporter() })] });
  const tracer = traces.getTracer('web');
  const root = tracer.startSpan('GET /cart', { kind: SpanKind.SERVER, attributes: { 'user.id': 'u-2' } });
  context.with(trace.setSpan(context.active(), root), () => {
    const child = tracer.startSpan('fetch prices', { kind: SpanKind.CLIENT });
    child.recordException(new Error('timeout'));
    child.setStatus({ code: SpanStatusCode.ERROR, message: 'timeout' });
    logs.getLogger('web').emit({ severityNumber: 17, severityText: 'ERROR', body: { event: 'prices', password: 'hunter2' }, attributes: { attempt: 3 } });
    child.end();
  });
  root.end();
  await traces.shutdown();
  await logs.shutdown();
  server.close();
});
