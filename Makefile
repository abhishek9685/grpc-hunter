.PHONY: build test vet fmt demo clean

build:
	go build -o bin/grpc-hunter ./cmd/grpc-hunter
	go build -o bin/grpc-hacklab ./cmd/grpc-hacklab

test:
	go test -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

demo: build
	bash demo/demo.sh

clean:
	rm -rf bin
