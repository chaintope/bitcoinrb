# Image for the Anthropic OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this with the bitcoinrb repository as the build context and then analyses the
# image with no network access, so everything the library and its specs need is fetched here.
FROM ruby:4.0-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8

# Native dependencies:
#   - libleveldb-dev: the leveldb-native gem (used by Bitcoin::Wallet and the SPV/UTXO stores in the specs)
#   - autoconf/automake/libtool: building libsecp256k1 below
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates build-essential git pkg-config \
      autoconf automake libtool \
      libleveldb-dev \
    && rm -rf /var/lib/apt/lists/*

# libsecp256k1, used through FFI (secp256k1rb gem) when SECP256K1_LIB_PATH is set.
# Built from source with every module the bindings attach (recovery, schnorrsig, extrakeys, ellswift, musig),
# with debug info. lib/bitcoin/secp256k1/native.rb targets v0.8.0.
ARG SECP256K1_VERSION=v0.8.0
RUN git clone --depth 1 --branch "${SECP256K1_VERSION}" https://github.com/bitcoin-core/secp256k1.git /opt/secp256k1-src \
    && cd /opt/secp256k1-src \
    && ./autogen.sh \
    && ./configure --prefix=/usr/local \
         --enable-module-recovery --enable-module-schnorrsig --enable-module-extrakeys \
         --enable-module-ellswift --enable-module-musig \
         --disable-benchmark --disable-tests --disable-exhaustive-tests \
         CFLAGS="-g -O2 -fno-omit-frame-pointer" \
    && make -j"$(nproc)" \
    && make install \
    && ldconfig

# spec/spec_helper.rb loads this library for examples tagged :use_secp256k1 (it falls back to the
# prebuilt spec/lib/libsecp256k1.so when the variable is unset).
ENV TEST_LIBSECP256K1_PATH=/usr/local/lib/libsecp256k1.so

# scanner contract: the checkout lives inside the image, at /src
COPY . /src
WORKDIR /src

# Install every gem of the Gemfile and gemspec (runtime and test) into the image.
RUN bundle install --jobs "$(nproc)" --retry 3

# Run the specs so the image is known to work, without failing the build on a failing example.
# The specs do not need the network: RPC calls are stubbed with WebMock, and LevelDB data goes to Dir.tmpdir.
RUN bundle exec rspec --format progress || echo "WARNING: rspec reported failures"
