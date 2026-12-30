package tracing

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/DavidBachmann/nightwatch/internal/config"
)

// The batch limits. The queue bounds memory, and a full queue drops new
// spans instead of waiting.
const (
	maxQueueSize   = 2048
	maxExportBatch = 512
	batchTimeout   = 5 * time.Second
	exportTimeout  = 10 * time.Second
	// ShutdownTimeout bounds the last export when the detector stops.
	ShutdownTimeout = 5 * time.Second
	scopeName       = "github.com/DavidBachmann/nightwatch/internal/tracing"
	tracesPath      = "/v1/traces"
)

// Provider exports the spans of job attempts.
type Provider struct {
	tp            *sdktrace.TracerProvider
	tracer        trace.Tracer
	modelProvider string
}

// New returns a Provider that sends OTLP/HTTP JSON to the endpoint of an
// enabled tracing config. It sends nothing until the first attempt.
func New(cfg config.Tracing, log *slog.Logger) (*Provider, error) {
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("tracing endpoint: %w", err)
	}
	if endpoint.Path == "" || endpoint.Path == "/" {
		endpoint.Path = tracesPath
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	return NewWithExporter(cfg, newOTLPExporter(endpoint.String(), cfg.Headers, transport, log)), nil
}

// NewWithExporter returns a Provider that hands its spans to exp through
// the same bounded batch processor that New uses.
func NewWithExporter(cfg config.Tracing, exp sdktrace.SpanExporter) *Provider {
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp,
			sdktrace.WithMaxQueueSize(maxQueueSize),
			sdktrace.WithMaxExportBatchSize(maxExportBatch),
			sdktrace.WithBatchTimeout(batchTimeout),
			sdktrace.WithExportTimeout(exportTimeout),
		),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", cfg.ServiceName))),
	)
	return &Provider{
		tp:            tp,
		tracer:        tp.Tracer(scopeName, trace.WithSchemaURL(schemaURL)),
		modelProvider: cfg.ModelProvider,
	}
}

// RecordAttempt turns an attempt into spans and queues them. It returns at
// once, whatever the state of the collector.
func (p *Provider) RecordAttempt(a Attempt) {
	record(p.tracer, p.modelProvider, a)
}

// Shutdown exports the queued spans within ctx and stops the provider.
func (p *Provider) Shutdown(ctx context.Context) error {
	return p.tp.Shutdown(ctx)
}
