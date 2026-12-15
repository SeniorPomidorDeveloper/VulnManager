package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	queueName     = "vulnmanager.bdu.enrichment"
	eventType     = "bdu.enrichment.available"
	contentType   = "application/x-protobuf"
	schemaName    = "google.protobuf.Empty"
	schemaVersion = int32(1)
)

func (s *service) runBroker(ctx context.Context) error {
	conn, err := amqp.DialConfig(s.config.amqpURL, amqp.Config{Dial: amqp.DefaultDial(5 * time.Second)})
	if err != nil {
		return err
	}
	defer func() { _ = conn.CloseDeadline(time.Now().Add(time.Second)) }()
	ch, err := conn.Channel()
	if err != nil {
		return err
	}
	if _, err := ch.QueueDeclare(queueName, true, false, false, false, nil); err != nil {
		return err
	}
	if err := ch.Qos(1, 0, false); err != nil {
		return err
	}
	messages, err := ch.Consume(queueName, "", false, false, false, false, nil)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-messages:
			if !ok {
				return errors.New("enrichment consumer closed")
			}
			if msg.Type != eventType || msg.ContentType != contentType ||
				msg.Headers["schema"] != schemaName || msg.Headers["schema_version"] != schemaVersion || len(msg.Body) != 0 {
				s.metrics.jobs.WithLabelValues("invalid_notification").Inc()
				if err := msg.Reject(false); err != nil {
					return err
				}
				continue
			}
			jobCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			start := time.Now()
			done, err := s.processJob(jobCtx)
			cancel()
			if err != nil {
				s.metrics.jobs.WithLabelValues("error").Inc()
				s.log.Error("enrichment task failed", "error", err)
			} else if done {
				s.metrics.jobs.WithLabelValues("completed").Inc()
			}
			if done || err != nil {
				s.metrics.jobDuration.Observe(time.Since(start).Seconds())
			}
			if err := msg.Ack(false); err != nil {
				return err
			}
		case <-ticker.C:
			if err := s.publishWakeups(ctx, ch); err != nil {
				return err
			}
		}
	}
}

func (s *service) publishWakeups(parent context.Context, ch *amqp.Channel) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var locked bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(840498, 2)").Scan(&locked); err != nil || !locked {
		return err
	}
	var pending int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT 1 FROM bdu_enrichment_job WHERE available_at <= now()
		AND EXISTS (SELECT 1 FROM bdu_snapshot WHERE singleton) LIMIT 32
	)`).Scan(&pending)
	if err != nil || pending == 0 {
		return err
	}
	queue, err := ch.QueueInspect(queueName)
	if err != nil {
		return err
	}
	for i := queue.Messages; i < pending; i++ {
		err := ch.PublishWithContext(ctx, "", queueName, false, false, amqp.Publishing{
			Headers: amqp.Table{"schema": schemaName, "schema_version": schemaVersion},
			Type:    eventType, ContentType: contentType, DeliveryMode: amqp.Persistent,
		})
		if err != nil {
			return fmt.Errorf("publish enrichment notification: %w", err)
		}
	}
	return tx.Commit(ctx)
}
