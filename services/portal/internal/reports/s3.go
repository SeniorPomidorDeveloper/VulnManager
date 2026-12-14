package reports

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type S3Config struct {
	Endpoint        string
	AccessKeyID     string
	SecretAccessKey string
	UseSSL          bool
	Bucket          string
}

type S3Reader struct {
	client *minio.Client
	bucket string
}

func NewS3Reader(cfg S3Config) (*S3Reader, error) {
	client, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		Secure: cfg.UseSSL,
	})
	if err != nil {
		return nil, err
	}
	return &S3Reader{client: client, bucket: cfg.Bucket}, nil
}

func (s *S3Reader) Open(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	object, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, unavailable(err)
	}
	info, err := object.Stat()
	if err != nil {
		_ = object.Close()
		return nil, 0, unavailable(err)
	}
	return object, info.Size, nil
}

func unavailable(err error) error {
	response := minio.ToErrorResponse(err)
	if response.Code == "NoSuchKey" || response.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	return errors.Join(ErrUnavailable, err)
}
