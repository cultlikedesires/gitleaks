package logging

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLogger points the package logger at a buffer for the duration of the test.
func captureLogger(t *testing.T, level zerolog.Level) *bytes.Buffer {
	t.Helper()

	original := Logger
	t.Cleanup(func() {
		Logger = original
	})

	buf := &bytes.Buffer{}
	Logger = zerolog.New(buf).Level(level)
	return buf
}

func TestDefaultLogger(t *testing.T) {
	assert.Equal(t, zerolog.InfoLevel, Logger.GetLevel())
}

func TestLevels(t *testing.T) {
	tests := []struct {
		name  string
		event func() *zerolog.Event
		level string
	}{
		{name: "trace", event: Trace, level: "trace"},
		{name: "debug", event: Debug, level: "debug"},
		{name: "info", event: Info, level: "info"},
		{name: "warn", event: Warn, level: "warn"},
		{name: "error", event: Error, level: "error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := captureLogger(t, zerolog.TraceLevel)

			tt.event().Msg("hello")

			assert.JSONEq(t, `{"level":"`+tt.level+`","message":"hello"}`, buf.String())
		})
	}
}

func TestErr(t *testing.T) {
	buf := captureLogger(t, zerolog.TraceLevel)

	Err(assert.AnError).Msg("something went wrong")

	assert.JSONEq(
		t,
		`{"level":"error","error":"`+assert.AnError.Error()+`","message":"something went wrong"}`,
		buf.String(),
	)
}

func TestErr_NilError(t *testing.T) {
	buf := captureLogger(t, zerolog.TraceLevel)

	Err(nil).Msg("all good")

	assert.JSONEq(t, `{"level":"info","message":"all good"}`, buf.String())
}

func TestWith(t *testing.T) {
	buf := captureLogger(t, zerolog.TraceLevel)

	logger := With().Str("path", "main.go").Logger()
	logger.Info().Msg("scanning")

	assert.JSONEq(t, `{"level":"info","path":"main.go","message":"scanning"}`, buf.String())
}

func TestLevelFiltering(t *testing.T) {
	buf := captureLogger(t, zerolog.WarnLevel)

	Debug().Msg("not logged")
	Info().Msg("not logged")

	assert.Empty(t, buf.String())

	Warn().Msg("logged")
	assert.Contains(t, buf.String(), "logged")
}

func TestPanic(t *testing.T) {
	captureLogger(t, zerolog.TraceLevel)

	require.Panics(t, func() {
		Panic().Msg("boom")
	})
}
