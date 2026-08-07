# Copyright 2026 syzkaller project authors. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

FROM gcr.io/syzkaller/env:latest

RUN apt-get update --allow-releaseinfo-change && \
	DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
		g++-loongarch64-linux-gnu && \
	apt-get clean autoclean && \
	rm -rf /var/lib/apt/lists/*

RUN loongarch64-linux-gnu-gcc --version && \
	loongarch64-linux-gnu-g++ --version
