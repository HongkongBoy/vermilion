@echo off
set GOOS=linux
set GOARCH=amd64
set CGO_ENABLED=0
D:\tools\go\bin\go.exe build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=1.0.3" -o dist\vermilion-linux-amd64\vermilion ./cmd/vermilion
