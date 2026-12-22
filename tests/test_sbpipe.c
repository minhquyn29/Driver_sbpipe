#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define PKT_SIZE   64
#define PKT_MAGIC  0x53425030U /* "SBP0" */
#define MAX_STRESS_W 32

static void sleep_ms(int ms)
{
	struct timespec ts;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (long)(ms % 1000) * 1000000L;
	while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
		;
}

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int write_all(int fd, const void *buf, size_t n)
{
	const uint8_t *p = buf;
	size_t off = 0;

	while (off < n) {
		ssize_t w = write(fd, p + off, n - off);
		if (w <= 0)
			return -1;
		off += (size_t)w;
	}
	return 0;
}

static ssize_t read_all_or_eof(int fd, void *buf, size_t n)
{
	uint8_t *p = buf;
	size_t off = 0;

	while (off < n) {
		ssize_t r = read(fd, p + off, n - off);
		if (r < 0)
			return -1;
		if (r == 0)
			break;
		off += (size_t)r;
	}
	return (ssize_t)off;
}

static uint32_t fnv1a_32(const uint8_t *data, size_t len)
{
	uint32_t h = 2166136261U;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= data[i];
		h *= 16777619U;
	}
	return h;
}

static void fill_packet(uint8_t pkt[PKT_SIZE], uint32_t wid, uint64_t seq)
{
	uint32_t magic = PKT_MAGIC;
	uint32_t crc;
	size_t i;

	memcpy(pkt + 0, &magic, 4);
	memcpy(pkt + 4, &wid, 4);
	memcpy(pkt + 8, &seq, 8);
	for (i = 16; i < 60; i++)
		pkt[i] = (uint8_t)(wid * 37U + (uint32_t)(seq * 13ULL) + (uint32_t)i);
	crc = fnv1a_32(pkt, 60);
	memcpy(pkt + 60, &crc, 4);
}

static int verify_packet(const uint8_t pkt[PKT_SIZE], uint32_t num_w,
			 uint32_t *out_wid, uint64_t *out_seq)
{
	uint32_t magic, wid, crc, expect_crc;
	uint64_t seq;
	size_t i;

	memcpy(&magic, pkt + 0, 4);
	if (magic != PKT_MAGIC)
		return 1; /* bad magic */
	memcpy(&wid, pkt + 4, 4);
	if (wid >= num_w)
		return 2; /* bad writer id */
	memcpy(&seq, pkt + 8, 8);
	for (i = 16; i < 60; i++) {
		uint8_t exp = (uint8_t)(wid * 37U + (uint32_t)(seq * 13ULL) + (uint32_t)i);
		if (pkt[i] != exp)
			return 3; /* bad payload */
	}
	memcpy(&crc, pkt + 60, 4);
	expect_crc = fnv1a_32(pkt, 60);
	if (crc != expect_crc)
		return 4; /* bad crc */

	*out_wid = wid;
	*out_seq = seq;
	return 0;
}

/* ---- Sequence tracker cho multi-writer / multi-reader ---- */
struct seq_tracker {
	uint64_t base;
	uint64_t *words;
	size_t cap_words;
	uint64_t seen;
	uint64_t dups;
	uint64_t oob;
	uint64_t max_seq_plus1;
};

static int tracker_init(struct seq_tracker *t)
{
	memset(t, 0, sizeof(*t));
	t->cap_words = 1024; /* 65,536 bits */
	t->words = calloc(t->cap_words, sizeof(uint64_t));
	return t->words ? 0 : -1;
}

static void tracker_free(struct seq_tracker *t)
{
	free(t->words);
	t->words = NULL;
}

static void tracker_mark(struct seq_tracker *t, uint64_t seq)
{
	uint64_t off, mask;
	size_t word_idx, bit_idx, adv;

	if (seq < t->base) {
		t->dups++;
		return;
	}
	off = seq - t->base;
	word_idx = (size_t)(off / 64);
	bit_idx = (size_t)(off % 64);

	if (word_idx >= t->cap_words) {
		size_t new_cap = t->cap_words;
		uint64_t *nw;

		if (word_idx >= (1U << 20)) {
			t->oob++;
			return;
		}
		while (new_cap <= word_idx)
			new_cap *= 2;
		nw = realloc(t->words, new_cap * sizeof(uint64_t));
		if (!nw) {
			t->oob++;
			return;
		}
		memset(nw + t->cap_words, 0, (new_cap - t->cap_words) * sizeof(uint64_t));
		t->words = nw;
		t->cap_words = new_cap;
	}

	mask = 1ULL << bit_idx;
	if (t->words[word_idx] & mask) {
		t->dups++;
		return;
	}
	t->words[word_idx] |= mask;
	t->seen++;
	if (seq + 1 > t->max_seq_plus1)
		t->max_seq_plus1 = seq + 1;

	adv = 0;
	while (adv < t->cap_words && t->words[adv] == UINT64_MAX)
		adv++;
	if (adv > 0) {
		if (adv < t->cap_words)
			memmove(t->words, t->words + adv, (t->cap_words - adv) * sizeof(uint64_t));
		memset(t->words + (t->cap_words - adv), 0, adv * sizeof(uint64_t));
		t->base += (uint64_t)adv * 64ULL;
	}
}

/* ---- TC01: lseek -> ESPIPE & xac minh capacity thuc ---- */
static int tc_lseek_cap(const char *dev, size_t cap)
{
	int fd, nfd;
	size_t total = 0;
	uint8_t buf[256];
	uint8_t *drain;

	memset(buf, 0x5A, sizeof(buf));
	fd = open(dev, O_RDWR);
	if (fd < 0) { perror("open"); return 1; }

	if (lseek(fd, 0, SEEK_SET) != -1 || errno != ESPIPE) {
		fprintf(stderr, "SEEK_SET expected ESPIPE, got errno=%d\n", errno);
		close(fd); return 1;
	}
	if (lseek(fd, 5, SEEK_CUR) != -1 || errno != ESPIPE) {
		fprintf(stderr, "SEEK_CUR expected ESPIPE, got errno=%d\n", errno);
		close(fd); return 1;
	}
	if (lseek(fd, 0, SEEK_END) != -1 || errno != ESPIPE) {
		fprintf(stderr, "SEEK_END expected ESPIPE, got errno=%d\n", errno);
		close(fd); return 1;
	}
	close(fd);

	nfd = open(dev, O_RDWR | O_NONBLOCK);
	if (nfd < 0) { perror("open nonblock"); return 1; }
	for (;;) {
		ssize_t w = write(nfd, buf, 128);
		if (w < 0) {
			if (errno == EAGAIN)
				break;
			perror("write"); close(nfd); return 1;
		}
		total += (size_t)w;
		if (total > cap + 1024)
			break;
	}
	drain = malloc(total + 16);
	if (!drain) { close(nfd); return 1; }
	if (read_all_or_eof(nfd, drain, total) != (ssize_t)total) {
		fprintf(stderr, "drain failed\n");
		free(drain); close(nfd); return 1;
	}
	free(drain);
	close(nfd);

	if (total != cap) {
		fprintf(stderr, "actual capacity=%zu, expected=%zu\n", total, cap);
		return 1;
	}
	printf("lseek=ESPIPE, actual_capacity=%zu OK\n", total);
	return 0;
}

/* ---- TC02: co lap hai thiet bi ---- */
static int tc_isolation(const char *dev0, const char *dev1, size_t cap)
{
	int fd0, fd1;
	uint8_t *fill, *rd0, msg1[32], rd1[32];
	size_t i;

	fill = malloc(cap);
	rd0 = malloc(cap);
	if (!fill || !rd0) { free(fill); free(rd0); return 1; }
	for (i = 0; i < cap; i++)
		fill[i] = (uint8_t)(i & 0xFF);
	memset(msg1, 0xA5, sizeof(msg1));

	fd0 = open(dev0, O_RDWR | O_NONBLOCK);
	fd1 = open(dev1, O_RDWR | O_NONBLOCK);
	if (fd0 < 0 || fd1 < 0) {
		perror("open");
		if (fd0 >= 0) close(fd0);
		if (fd1 >= 0) close(fd1);
		free(fill); free(rd0);
		return 1;
	}

	if (write_all(fd0, fill, cap) != 0) {
		fprintf(stderr, "fill dev0 failed\n");
		goto fail;
	}
	if (write(fd0, "X", 1) != -1 || errno != EAGAIN) {
		fprintf(stderr, "dev0 expected full/EAGAIN\n");
		goto fail;
	}
	if (write_all(fd1, msg1, sizeof(msg1)) != 0) {
		fprintf(stderr, "dev1 blocked by dev0\n");
		goto fail;
	}
	if (read_all_or_eof(fd1, rd1, sizeof(rd1)) != (ssize_t)sizeof(rd1) ||
	    memcmp(rd1, msg1, sizeof(msg1)) != 0) {
		fprintf(stderr, "dev1 data mismatch\n");
		goto fail;
	}
	if (read_all_or_eof(fd0, rd0, cap) != (ssize_t)cap ||
	    memcmp(rd0, fill, cap) != 0) {
		fprintf(stderr, "dev0 data mismatch\n");
		goto fail;
	}

	close(fd0); close(fd1);
	free(fill); free(rd0);
	printf("isolation dev0/dev1 OK\n");
	return 0;
fail:
	close(fd0); close(fd1);
	free(fill); free(rd0);
	return 1;
}

/* ---- TC03: read FIFO & wrap-around ---- */
static int tc_read_fifo(const char *dev)
{
	int fd, round;
	uint8_t wbuf[700], rbuf[1000];
	size_t i, seq = 0, rseq = 0;
	const size_t chunks[] = { 1, 17, 100, 1000 };
	size_t total_read = 0, c;

	fd = open(dev, O_RDWR | O_NONBLOCK);
	if (fd < 0) { perror("open"); return 1; }

	/* 10 x 700 = 7000 > 4096 -> ep boc vong nhieu lan */
	for (round = 0; round < 10; round++) {
		for (i = 0; i < sizeof(wbuf); i++)
			wbuf[i] = (uint8_t)((seq++ * 7 + 3) & 0xFF);
		if (write_all(fd, wbuf, sizeof(wbuf)) != 0) {
			fprintf(stderr, "round %d write failed\n", round);
			close(fd); return 1;
		}
		if (read_all_or_eof(fd, rbuf, sizeof(wbuf)) != (ssize_t)sizeof(wbuf)) {
			fprintf(stderr, "round %d read failed\n", round);
			close(fd); return 1;
		}
		for (i = 0; i < sizeof(wbuf); i++) {
			uint8_t exp = (uint8_t)((rseq++ * 7 + 3) & 0xFF);
			if (rbuf[i] != exp) {
				fprintf(stderr, "FIFO mismatch round=%d i=%zu\n", round, i);
				close(fd); return 1;
			}
		}
	}

	/* Doc kich thuoc le, bao gom lon hon so byte dang co */
	for (i = 0; i < 500; i++)
		wbuf[i] = (uint8_t)(i & 0xFF);
	if (write_all(fd, wbuf, 500) != 0) { close(fd); return 1; }

	for (c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
		ssize_t r = read(fd, rbuf, chunks[c]);
		ssize_t exp_r = (c == 3) ? 382 : (ssize_t)chunks[c];
		if (r != exp_r) {
			fprintf(stderr, "chunk %zu expected %zd got %zd\n", c, exp_r, r);
			close(fd); return 1;
		}
		for (i = 0; i < (size_t)r; i++) {
			if (rbuf[i] != (uint8_t)((total_read + i) & 0xFF)) {
				fprintf(stderr, "chunk %zu mismatch at %zu\n", c, i);
				close(fd); return 1;
			}
		}
		total_read += (size_t)r;
	}
	if (read(fd, rbuf, 16) != -1 || errno != EAGAIN) {
		fprintf(stderr, "expected empty/EAGAIN after draining\n");
		close(fd); return 1;
	}

	close(fd);
	printf("FIFO wrap-around & odd chunks OK\n");
	return 0;
}

/* ---- Shared helper struct for blocking tests ---- */
struct blk_ctx {
	int fd;
	uint8_t buf[128];
	size_t len;
	ssize_t ret;
	int err;
	atomic_int done;
};

static void *reader_blk_fn(void *arg)
{
	struct blk_ctx *ctx = arg;
	errno = 0;
	ctx->ret = read(ctx->fd, ctx->buf, ctx->len);
	ctx->err = errno;
	atomic_store(&ctx->done, 1);
	return NULL;
}

static void *writer_blk_fn(void *arg)
{
	struct blk_ctx *ctx = arg;
	errno = 0;
	ctx->ret = write(ctx->fd, ctx->buf, ctx->len);
	ctx->err = errno;
	atomic_store(&ctx->done, 1);
	return NULL;
}

/* ---- TC04: read ngu khi rong + con writer ---- */
static int tc_read_block(const char *dev)
{
	int wfd, rfd;
	struct blk_ctx ctx;
	pthread_t th;
	const char *msg = "WAKE_READER";

	memset(&ctx, 0, sizeof(ctx));
	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { perror("open"); return 1; }

	ctx.fd = rfd;
	ctx.len = 32;
	atomic_store(&ctx.done, 0);
	if (pthread_create(&th, NULL, reader_blk_fn, &ctx) != 0) {
		close(wfd); close(rfd); return 1;
	}

	sleep_ms(300);
	if (atomic_load(&ctx.done) != 0) {
		fprintf(stderr, "reader did not block on empty pipe\n");
		close(wfd); close(rfd); pthread_join(th, NULL); return 1;
	}

	if (write_all(wfd, msg, strlen(msg)) != 0) {
		close(wfd); close(rfd); pthread_join(th, NULL); return 1;
	}
	pthread_join(th, NULL);
	close(wfd); close(rfd);

	if (ctx.ret != (ssize_t)strlen(msg) || memcmp(ctx.buf, msg, strlen(msg)) != 0) {
		fprintf(stderr, "unexpected wake read ret=%zd err=%d\n", ctx.ret, ctx.err);
		return 1;
	}
	printf("read block & wake OK\n");
	return 0;
}

/* ---- TC05: read EOF ---- */
static int tc_read_eof(const char *dev)
{
	int rfd, wfd;
	uint8_t buf[64];
	struct blk_ctx ctx;
	pthread_t th;
	const char *msg = "TAIL_BYTES";
	ssize_t r;

	/* (a) khong con writer */
	rfd = open(dev, O_RDONLY);
	if (rfd < 0) { perror("open"); return 1; }
	r = read(rfd, buf, sizeof(buf));
	close(rfd);
	if (r != 0) {
		fprintf(stderr, "expected EOF=0 with no writers, got %zd\n", r);
		return 1;
	}

	/* (b) reader dang ngu, writer cuoi dong */
	memset(&ctx, 0, sizeof(ctx));
	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { perror("open"); return 1; }
	ctx.fd = rfd;
	ctx.len = 16;
	atomic_store(&ctx.done, 0);
	pthread_create(&th, NULL, reader_blk_fn, &ctx);
	sleep_ms(300);
	if (atomic_load(&ctx.done) != 0) {
		fprintf(stderr, "reader did not block before writer close\n");
		close(wfd); close(rfd); pthread_join(th, NULL); return 1;
	}
	close(wfd);
	pthread_join(th, NULL);
	close(rfd);
	if (ctx.ret != 0) {
		fprintf(stderr, "expected woken EOF=0, got %zd err=%d\n", ctx.ret, ctx.err);
		return 1;
	}

	/* (c) con du lieu roi writer dong */
	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { perror("open"); return 1; }
	if (write_all(wfd, msg, strlen(msg)) != 0) { close(wfd); close(rfd); return 1; }
	close(wfd);
	r = read(rfd, buf, sizeof(buf));
	if (r != (ssize_t)strlen(msg) || memcmp(buf, msg, strlen(msg)) != 0) {
		fprintf(stderr, "expected tail data before EOF, got %zd\n", r);
		close(rfd); return 1;
	}
	r = read(rfd, buf, sizeof(buf));
	close(rfd);
	if (r != 0) {
		fprintf(stderr, "expected EOF after tail data, got %zd\n", r);
		return 1;
	}
	printf("read EOF cases OK\n");
	return 0;
}

/* ---- TC06: write partial khi > 64 va con it cho ---- */
static int tc_write_partial(const char *dev, size_t cap)
{
	int fd;
	uint8_t *b1, *b2, *rd;
	size_t first_len = cap - 1096;
	ssize_t w;
	size_t i;

	b1 = malloc(first_len);
	b2 = malloc(2000);
	rd = malloc(cap);
	if (!b1 || !b2 || !rd) { free(b1); free(b2); free(rd); return 1; }
	memset(b1, 0x11, first_len);
	for (i = 0; i < 2000; i++)
		b2[i] = (uint8_t)(0x40 + (i % 61));

	fd = open(dev, O_RDWR);
	if (fd < 0) { perror("open"); free(b1); free(b2); free(rd); return 1; }

	if (write_all(fd, b1, first_len) != 0) {
		close(fd); free(b1); free(b2); free(rd); return 1;
	}
	w = write(fd, b2, 2000);
	if (w != 1096) {
		fprintf(stderr, "expected partial write 1096, got %zd\n", w);
		close(fd); free(b1); free(b2); free(rd); return 1;
	}
	if (read_all_or_eof(fd, rd, cap) != (ssize_t)cap) {
		fprintf(stderr, "drain failed\n");
		close(fd); free(b1); free(b2); free(rd); return 1;
	}
	if (memcmp(rd, b1, first_len) != 0 || memcmp(rd + first_len, b2, 1096) != 0) {
		fprintf(stderr, "partial write data mismatch\n");
		close(fd); free(b1); free(b2); free(rd); return 1;
	}

	close(fd); free(b1); free(b2); free(rd);
	printf("partial write (1096/2000) OK\n");
	return 0;
}

/* ---- TC07: write ngu khi buffer day ---- */
static int tc_write_block(const char *dev, size_t cap)
{
	int wfd, rfd;
	uint8_t *fill, *rd, tail[4];
	struct blk_ctx ctx;
	pthread_t th;

	fill = malloc(cap);
	rd = malloc(cap);
	if (!fill || !rd) { free(fill); free(rd); return 1; }
	memset(fill, 0x33, cap);

	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { perror("open"); free(fill); free(rd); return 1; }

	if (write_all(wfd, fill, cap) != 0) goto fail;

	memset(&ctx, 0, sizeof(ctx));
	ctx.fd = wfd;
	memcpy(ctx.buf, "PLUS", 4);
	ctx.len = 4;
	atomic_store(&ctx.done, 0);
	pthread_create(&th, NULL, writer_blk_fn, &ctx);

	sleep_ms(300);
	if (atomic_load(&ctx.done) != 0) {
		fprintf(stderr, "writer did not block on full buffer\n");
		pthread_join(th, NULL);
		goto fail;
	}
	if (read_all_or_eof(rfd, rd, cap) != (ssize_t)cap ||
	    memcmp(rd, fill, cap) != 0) {
		fprintf(stderr, "buffer data mismatch\n");
		pthread_join(th, NULL);
		goto fail;
	}
	pthread_join(th, NULL);
	if (ctx.ret != 4) {
		fprintf(stderr, "woken write expected 4, got %zd err=%d\n", ctx.ret, ctx.err);
		goto fail;
	}
	if (read_all_or_eof(rfd, tail, 4) != 4 || memcmp(tail, "PLUS", 4) != 0) {
		fprintf(stderr, "tail mismatch\n");
		goto fail;
	}

	close(wfd); close(rfd); free(fill); free(rd);
	printf("write block & wake OK\n");
	return 0;
fail:
	close(wfd); close(rfd); free(fill); free(rd);
	return 1;
}

/* ---- TC08: write <= 64 nguyen tu ---- */
struct atom_w_arg {
	int fd;
	uint32_t wid;
	uint64_t count;
	int err;
};

static void *atom_writer_fn(void *arg)
{
	struct atom_w_arg *a = arg;
	uint8_t pkt[PKT_SIZE];
	uint64_t seq;

	for (seq = 0; seq < a->count; seq++) {
		fill_packet(pkt, a->wid, seq);
		if (write(a->fd, pkt, PKT_SIZE) != PKT_SIZE) {
			a->err = 1;
			return NULL;
		}
	}
	return NULL;
}

static int tc_write_atomic64(const char *dev, size_t cap)
{
	int wfd, rfd, i;
	uint8_t *fill, *rd, pkt[PKT_SIZE];
	struct blk_ctx ctx;
	pthread_t th, wth[4];
	int wfds[4];
	struct atom_w_arg wa[4];
	struct seq_tracker tr[4];
	uint64_t total_expect = 4ULL * 2000ULL, total_got = 0;
	int bad = 0;

	/* (a) bien: con trong 30 byte, write(64) blocking phai ngu */
	fill = malloc(cap);
	rd = malloc(cap + 128);
	if (!fill || !rd) { free(fill); free(rd); return 1; }
	memset(fill, 0x22, cap);
	fill_packet(pkt, 0, 999);

	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { free(fill); free(rd); return 1; }

	if (write_all(wfd, fill, cap - 30) != 0) {
		close(wfd); close(rfd); free(fill); free(rd); return 1;
	}
	memset(&ctx, 0, sizeof(ctx));
	ctx.fd = wfd;
	memcpy(ctx.buf, pkt, PKT_SIZE);
	ctx.len = PKT_SIZE;
	atomic_store(&ctx.done, 0);
	pthread_create(&th, NULL, writer_blk_fn, &ctx);

	sleep_ms(300);
	if (atomic_load(&ctx.done) != 0) {
		fprintf(stderr, "atomic write(64) did not block when only 30 bytes free\n");
		close(rfd); pthread_join(th, NULL); close(wfd); free(fill); free(rd);
		return 1;
	}
	if (read_all_or_eof(rfd, rd, 100) != 100) {
		pthread_join(th, NULL); close(wfd); close(rfd); free(fill); free(rd);
		return 1;
	}
	pthread_join(th, NULL);
	if (ctx.ret != PKT_SIZE) {
		fprintf(stderr, "atomic write(64) ret=%zd\n", ctx.ret);
		close(wfd); close(rfd); free(fill); free(rd); return 1;
	}
	close(wfd);
	if (read_all_or_eof(rfd, rd, cap - 130 + PKT_SIZE) != (ssize_t)(cap - 130 + PKT_SIZE)) {
		close(rfd); free(fill); free(rd); return 1;
	}
	if (memcmp(rd + (cap - 130), pkt, PKT_SIZE) != 0) {
		fprintf(stderr, "atomic write(64) payload corrupted\n");
		close(rfd); free(fill); free(rd); return 1;
	}
	close(rfd);
	free(fill); free(rd);

	/* (b) 4 writer dong thoi x 2000 goi 64 byte */
	rfd = open(dev, O_RDONLY);
	if (rfd < 0) return 1;
	for (i = 0; i < 4; i++) {
		wfds[i] = open(dev, O_WRONLY);
		if (wfds[i] < 0) return 1;
		wa[i].fd = wfds[i];
		wa[i].wid = (uint32_t)i;
		wa[i].count = 2000;
		wa[i].err = 0;
		tracker_init(&tr[i]);
	}
	for (i = 0; i < 4; i++)
		pthread_create(&wth[i], NULL, atom_writer_fn, &wa[i]);

	for (i = 0; i < 4; i++) {
		/* Close writer handles from helper thread or after reading? Better join later */
		(void)i;
	}
	while (total_got < total_expect) {
		ssize_t r = read(rfd, pkt, PKT_SIZE);
		uint32_t wid = 0;
		uint64_t seq = 0;
		if (r != PKT_SIZE) {
			fprintf(stderr, "atomic concurrent read got r=%zd\n", r);
			bad++;
			break;
		}
		if (verify_packet(pkt, 4, &wid, &seq) != 0) {
			fprintf(stderr, "atomic concurrent verify failed at pkt %llu\n",
				(unsigned long long)total_got);
			bad++;
			break;
		}
		tracker_mark(&tr[wid], seq);
		total_got++;
	}
	for (i = 0; i < 4; i++) {
		pthread_join(wth[i], NULL);
		close(wfds[i]);
		if (wa[i].err || tr[i].seen != 2000 || tr[i].dups != 0 ||
		    tr[i].oob != 0 || tr[i].max_seq_plus1 != 2000)
			bad++;
		tracker_free(&tr[i]);
	}
	close(rfd);
	if (bad) {
		fprintf(stderr, "atomic64 concurrent failed bad=%d got=%llu\n",
			bad, (unsigned long long)total_got);
		return 1;
	}
	printf("atomic64 boundary & 4-writer interleaving OK (%llu pkts)\n",
	       (unsigned long long)total_got);
	return 0;
}

/* ---- TC09: O_NONBLOCK -> EAGAIN ---- */
static int tc_nonblock(const char *dev, size_t cap)
{
	int wfd, nwfd, nrfd;
	uint8_t *fill, *rd, pkt[PKT_SIZE], big[200];

	fill = malloc(cap);
	rd = malloc(cap);
	if (!fill || !rd) { free(fill); free(rd); return 1; }
	memset(fill, 0x44, cap);
	memset(pkt, 0x77, sizeof(pkt));
	memset(big, 0x88, sizeof(big));

	wfd = open(dev, O_WRONLY);
	nwfd = open(dev, O_WRONLY | O_NONBLOCK);
	nrfd = open(dev, O_RDONLY | O_NONBLOCK);
	if (wfd < 0 || nwfd < 0 || nrfd < 0) { free(fill); free(rd); return 1; }

	/* rong + con writer -> EAGAIN */
	if (read(nrfd, rd, 16) != -1 || errno != EAGAIN) {
		fprintf(stderr, "nonblock read empty expected EAGAIN, got errno=%d\n", errno);
		goto fail;
	}
	/* con 30 byte, write(64) nonblock -> EAGAIN va khong doi buffer */
	if (write_all(wfd, fill, cap - 30) != 0) goto fail;
	if (write(nwfd, pkt, PKT_SIZE) != -1 || errno != EAGAIN) {
		fprintf(stderr, "nonblock write(64) free=30 expected EAGAIN, got errno=%d\n", errno);
		goto fail;
	}
	/* do day 30 byte con lai */
	if (write_all(wfd, fill + (cap - 30), 30) != 0) goto fail;
	if (write(nwfd, "x", 1) != -1 || errno != EAGAIN) {
		fprintf(stderr, "nonblock write(1) full expected EAGAIN\n");
		goto fail;
	}
	if (write(nwfd, big, sizeof(big)) != -1 || errno != EAGAIN) {
		fprintf(stderr, "nonblock write(200) full expected EAGAIN\n");
		goto fail;
	}
	if (read_all_or_eof(nrfd, rd, cap) != (ssize_t)cap ||
	    memcmp(rd, fill, cap) != 0) {
		fprintf(stderr, "buffer changed after EAGAIN write(64)\n");
		goto fail;
	}
	close(wfd);
	close(nwfd);
	/* rong + khong con writer -> EOF (0) */
	if (read(nrfd, rd, 16) != 0) {
		fprintf(stderr, "nonblock read EOF expected 0\n");
		close(nrfd); free(fill); free(rd); return 1;
	}
	close(nrfd);
	free(fill); free(rd);
	printf("O_NONBLOCK EAGAIN & EOF OK\n");
	return 0;
fail:
	close(wfd); close(nwfd); close(nrfd);
	free(fill); free(rd);
	return 1;
}

/* ---- TC10: signal -> ERESTARTSYS (test EINTR & SA_RESTART) ---- */
static atomic_int g_sig_cnt;
static void sigusr1_handler(int s)
{
	(void)s;
	atomic_fetch_add(&g_sig_cnt, 1);
}

struct sig_helper_arg {
	pthread_t target;
	int unblock_fd;
	int is_read_unblock; /* 1: write byte to wake reader; 0: read to wake writer; -1: no unblock */
	size_t drain_len;
};

static void *sig_helper_fn(void *arg)
{
	struct sig_helper_arg *a = arg;
	uint8_t *tmp;

	sleep_ms(200);
	pthread_kill(a->target, SIGUSR1);
	if (a->is_read_unblock == 1) {
		sleep_ms(200);
		if (write(a->unblock_fd, "RESTART_OK", 10) != 10)
			perror("helper write");
	} else if (a->is_read_unblock == 0) {
		sleep_ms(200);
		tmp = malloc(a->drain_len);
		if (tmp) {
			(void)read_all_or_eof(a->unblock_fd, tmp, a->drain_len);
			free(tmp);
		}
	}
	return NULL;
}

static int tc_signal(const char *dev, size_t cap)
{
	struct sigaction sa, old_sa;
	pthread_t th;
	struct sig_helper_arg ha;
	int wfd, rfd;
	uint8_t buf[32], *fill;
	ssize_t ret;

	fill = malloc(cap);
	if (!fill) return 1;
	memset(fill, 0x55, cap);

	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { free(fill); return 1; }

	/* 10a: read khong co SA_RESTART -> EINTR */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sigaction(SIGUSR1, &sa, &old_sa);
	atomic_store(&g_sig_cnt, 0);
	ha.target = pthread_self();
	ha.is_read_unblock = -1;
	ha.unblock_fd = -1;
	ha.drain_len = 0;
	pthread_create(&th, NULL, sig_helper_fn, &ha);
	errno = 0;
	ret = read(rfd, buf, 16);
	pthread_join(th, NULL);
	if (ret != -1 || errno != EINTR || atomic_load(&g_sig_cnt) < 1) {
		fprintf(stderr, "10a read no SA_RESTART: ret=%zd errno=%d sig=%d\n",
			ret, errno, atomic_load(&g_sig_cnt));
		goto fail;
	}

	/* 10b: read CO SA_RESTART -> restart & hoan tat (chung minh -ERESTARTSYS) */
	sa.sa_flags = SA_RESTART;
	sigaction(SIGUSR1, &sa, NULL);
	atomic_store(&g_sig_cnt, 0);
	ha.target = pthread_self();
	ha.is_read_unblock = 1;
	ha.unblock_fd = wfd;
	pthread_create(&th, NULL, sig_helper_fn, &ha);
	errno = 0;
	ret = read(rfd, buf, 16);
	pthread_join(th, NULL);
	if (ret != 10 || memcmp(buf, "RESTART_OK", 10) != 0 || atomic_load(&g_sig_cnt) < 1) {
		fprintf(stderr, "10b read SA_RESTART: ret=%zd errno=%d sig=%d\n",
			ret, errno, atomic_load(&g_sig_cnt));
		goto fail;
	}

	/* 10c: write khong co SA_RESTART -> EINTR */
	if (write_all(wfd, fill, cap) != 0) goto fail;
	sa.sa_flags = 0;
	sigaction(SIGUSR1, &sa, NULL);
	atomic_store(&g_sig_cnt, 0);
	ha.target = pthread_self();
	ha.is_read_unblock = -1;
	pthread_create(&th, NULL, sig_helper_fn, &ha);
	errno = 0;
	ret = write(wfd, "W", 1);
	pthread_join(th, NULL);
	if (ret != -1 || errno != EINTR || atomic_load(&g_sig_cnt) < 1) {
		fprintf(stderr, "10c write no SA_RESTART: ret=%zd errno=%d sig=%d\n",
			ret, errno, atomic_load(&g_sig_cnt));
		goto fail;
	}

	/* 10d: write CO SA_RESTART -> restart & hoan tat */
	sa.sa_flags = SA_RESTART;
	sigaction(SIGUSR1, &sa, NULL);
	atomic_store(&g_sig_cnt, 0);
	ha.target = pthread_self();
	ha.is_read_unblock = 0;
	ha.unblock_fd = rfd;
	ha.drain_len = cap;
	pthread_create(&th, NULL, sig_helper_fn, &ha);
	errno = 0;
	ret = write(wfd, "W", 1);
	pthread_join(th, NULL);
	if (ret != 1 || atomic_load(&g_sig_cnt) < 1) {
		fprintf(stderr, "10d write SA_RESTART: ret=%zd errno=%d sig=%d\n",
			ret, errno, atomic_load(&g_sig_cnt));
		goto fail;
	}
	if (read(rfd, buf, 1) != 1 || buf[0] != 'W') {
		fprintf(stderr, "10d data mismatch\n");
		goto fail;
	}

	sigaction(SIGUSR1, &old_sa, NULL);
	close(wfd); close(rfd); free(fill);
	printf("signal EINTR & SA_RESTART (-ERESTARTSYS) OK\n");
	return 0;
fail:
	sigaction(SIGUSR1, &old_sa, NULL);
	close(wfd); close(rfd); free(fill);
	return 1;
}

/* ---- TC11: con tro user loi -> EFAULT, buffer khong doi ---- */
static int tc_efault(const char *dev)
{
	int wfd, rfd;
	const char *canary = "CANARY_DATA_123456";
	size_t clen = strlen(canary);
	long pg = sysconf(_SC_PAGESIZE);
	uint8_t *map, *page2, out[64];
	ssize_t r;
	void *volatile null_buf = NULL;

	map = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED) { perror("mmap"); return 1; }
	memset(map, 0xCC, (size_t)pg);
	page2 = map + pg;
	if (mprotect(page2, (size_t)pg, PROT_NONE) != 0) {
		perror("mprotect"); munmap(map, (size_t)pg * 2); return 1;
	}

	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { munmap(map, (size_t)pg * 2); return 1; }

	if (write_all(wfd, canary, clen) != 0) goto fail;

	/* read EFAULT: NULL, PROT_NONE, bien trang */
	if (read(rfd, null_buf, 10) != -1 || errno != EFAULT) {
		fprintf(stderr, "read(NULL) expected EFAULT\n"); goto fail;
	}
	if (read(rfd, page2, 10) != -1 || errno != EFAULT) {
		fprintf(stderr, "read(PROT_NONE) expected EFAULT\n"); goto fail;
	}
	if (read(rfd, page2 - 8, 16) != -1 || errno != EFAULT) {
		fprintf(stderr, "read(partial bad) expected EFAULT\n"); goto fail;
	}

	/* write EFAULT: NULL, <=64 bien trang, >64 bien trang */
	if (write(wfd, null_buf, 16) != -1 || errno != EFAULT) {
		fprintf(stderr, "write(NULL) expected EFAULT\n"); goto fail;
	}
	if (write(wfd, page2 - 16, 32) != -1 || errno != EFAULT) {
		fprintf(stderr, "write(32 partial bad) expected EFAULT\n"); goto fail;
	}
	if (write(wfd, page2 - 64, 200) != -1 || errno != EFAULT) {
		fprintf(stderr, "write(200 partial bad) expected EFAULT\n"); goto fail;
	}

	/* xac minh buffer khong doi mot byte nao */
	close(wfd);
	r = read(rfd, out, sizeof(out));
	if (r != (ssize_t)clen || memcmp(out, canary, clen) != 0) {
		fprintf(stderr, "canary corrupted! got r=%zd\n", r);
		close(rfd); munmap(map, (size_t)pg * 2); return 1;
	}
	if (read(rfd, out, sizeof(out)) != 0) {
		fprintf(stderr, "extra unexpected bytes in buffer\n");
		close(rfd); munmap(map, (size_t)pg * 2); return 1;
	}

	close(rfd);
	munmap(map, (size_t)pg * 2);
	printf("EFAULT & unchanged buffer OK\n");
	return 0;
fail:
	close(wfd); close(rfd);
	munmap(map, (size_t)pg * 2);
	return 1;
}

/* ---- TC12: poll() moi truong hop ---- */
static void *delayed_writer_fn(void *arg)
{
	int fd = *(int *)arg;
	sleep_ms(200);
	if (write(fd, "POLL_WAKE", 9) !=9)
		perror("delayed_writer write");
	return NULL;
}

static int tc_poll(const char *dev, size_t cap)
{
	int wfd, rfd, pr;
	struct pollfd pfd[2];
	uint8_t *fill, *rd;
	pthread_t th;

	fill = malloc(cap);
	rd = malloc(cap);
	if (!fill || !rd) { free(fill); free(rd); return 1; }
	memset(fill, 0x66, cap);

	wfd = open(dev, O_WRONLY);
	rfd = open(dev, O_RDONLY);
	if (wfd < 0 || rfd < 0) { free(fill); free(rd); return 1; }

	/* (a) rong + con writer: POLLOUT, khong POLLIN */
	pfd[0].fd = rfd; pfd[0].events = POLLIN;
	pfd[1].fd = wfd; pfd[1].events = POLLOUT;
	pr = poll(pfd, 2, 0);
	if (pr != 1 || (pfd[0].revents & POLLIN) || !(pfd[1].revents & POLLOUT)) {
		fprintf(stderr, "poll empty: pr=%d r=0x%x w=0x%x\n", pr, pfd[0].revents, pfd[1].revents);
		goto fail;
	}

	/* (b) blocking poll(POLLIN) duoc danh thuc khi writer ghi */
	pthread_create(&th, NULL, delayed_writer_fn, &wfd);
	pfd[0].fd = rfd; pfd[0].events = POLLIN; pfd[0].revents = 0;
	pr = poll(pfd, 1, 2000);
	pthread_join(th, NULL);
	if (pr != 1 || !(pfd[0].revents & POLLIN)) {
		fprintf(stderr, "poll wake failed: pr=%d rev=0x%x\n", pr, pfd[0].revents);
		goto fail;
	}

	/* (c) co du lieu + con cho: POLLIN | POLLOUT */
	pfd[0].fd = rfd; pfd[0].events = POLLIN;
	pfd[1].fd = wfd; pfd[1].events = POLLOUT;
	pr = poll(pfd, 2, 0);
	if (pr != 2 || !(pfd[0].revents & POLLIN) || !(pfd[1].revents & POLLOUT)) {
		fprintf(stderr, "poll partial: pr=%d r=0x%x w=0x%x\n", pr, pfd[0].revents, pfd[1].revents);
		goto fail;
	}
	if (read_all_or_eof(rfd, rd, 9) != 9) goto fail;

	/* (d) day: POLLIN, khong POLLOUT */
	if (write_all(wfd, fill, cap) != 0) goto fail;
	pfd[0].fd = rfd; pfd[0].events = POLLIN;
	pfd[1].fd = wfd; pfd[1].events = POLLOUT;
	pr = poll(pfd, 2, 0);
	if (pr != 1 || !(pfd[0].revents & POLLIN) || (pfd[1].revents & POLLOUT)) {
		fprintf(stderr, "poll full: pr=%d r=0x%x w=0x%x\n", pr, pfd[0].revents, pfd[1].revents);
		goto fail;
	}
	if (read_all_or_eof(rfd, rd, cap) != (ssize_t)cap) goto fail;

	/* (e) rong + het writer: POLLHUP */
	close(wfd);
	wfd = -1;
	pfd[0].fd = rfd; pfd[0].events = POLLIN; pfd[0].revents = 0;
	pr = poll(pfd, 1, 500);
	if (pr != 1 || !(pfd[0].revents & POLLHUP) || (pfd[0].revents & POLLIN)) {
		fprintf(stderr, "poll EOF: pr=%d rev=0x%x\n", pr, pfd[0].revents);
		goto fail;
	}

	close(rfd); free(fill); free(rd);
	printf("poll all states OK\n");
	return 0;
fail:
	if (wfd >= 0) close(wfd);
	close(rfd); free(fill); free(rd);
	return 1;
}

/* ---- Helper cho TC13: giu mo thiet bi de test rmmod ---- */
static int cmd_hold_open(const char *dev, const char *ready_file, const char *stop_file)
{
	int fd, rfd;

	fd = open(dev, O_RDONLY);
	if (fd < 0) { perror("hold_open open"); return 1; }
	rfd = open(ready_file, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (rfd < 0) { perror("hold_open ready"); close(fd); return 1; }
	close(rfd);

	while (access(stop_file, F_OK) != 0)
		sleep_ms(50);

	close(fd);
	return 0;
}

/* ---- TC14: stress test >= 4W / 4R, >= 60s ---- */
struct stress_state {
	int num_w;
	int num_r;
	uint64_t deadline_ms;
	pthread_mutex_t acct_lock;
	struct seq_tracker tr[MAX_STRESS_W];
	uint64_t sent[MAX_STRESS_W];
	atomic_uint_fast64_t total_sent;
	atomic_uint_fast64_t total_read;
	atomic_uint_fast64_t write_err;
	atomic_uint_fast64_t read_err;
	atomic_uint_fast64_t bad_len;
	atomic_uint_fast64_t bad_magic;
	atomic_uint_fast64_t bad_wid;
	atomic_uint_fast64_t bad_payload;
	atomic_uint_fast64_t bad_crc;
};

struct stress_thr_arg {
	struct stress_state *st;
	int id;
	int fd;
};

static void *stress_writer_fn(void *arg)
{
	struct stress_thr_arg *a = arg;
	struct stress_state *st = a->st;
	uint8_t pkt[PKT_SIZE];
	uint64_t seq = 0;

	while (now_ms() < st->deadline_ms) {
		fill_packet(pkt, (uint32_t)a->id, seq);
		ssize_t w = write(a->fd, pkt, PKT_SIZE);
		if (w != PKT_SIZE) {
			atomic_fetch_add(&st->write_err, 1);
			break;
		}
		seq++;
		if ((seq & 255ULL) == 0)
			atomic_fetch_add(&st->total_sent, 256);
	}
	atomic_fetch_add(&st->total_sent, seq & 255ULL);
	st->sent[a->id] = seq;
	close(a->fd);
	return NULL;
}

static void *stress_reader_fn(void *arg)
{
	struct stress_thr_arg *a = arg;
	struct stress_state *st = a->st;
	uint8_t pkt[PKT_SIZE];
	uint64_t local_cnt = 0;

	for (;;) {
		ssize_t r = read(a->fd, pkt, PKT_SIZE);
		if (r == 0)
			break;
		if (r < 0) {
			atomic_fetch_add(&st->read_err, 1);
			break;
		}
		if (r != PKT_SIZE) {
			atomic_fetch_add(&st->bad_len, 1);
			continue;
		}
		uint32_t wid = 0;
		uint64_t seq = 0;
		int v = verify_packet(pkt, (uint32_t)st->num_w, &wid, &seq);
		if (v == 1) { atomic_fetch_add(&st->bad_magic, 1); continue; }
		if (v == 2) { atomic_fetch_add(&st->bad_wid, 1); continue; }
		if (v == 3) { atomic_fetch_add(&st->bad_payload, 1); continue; }
		if (v == 4) { atomic_fetch_add(&st->bad_crc, 1); continue; }

		pthread_mutex_lock(&st->acct_lock);
		tracker_mark(&st->tr[wid], seq);
		pthread_mutex_unlock(&st->acct_lock);

		local_cnt++;
		if ((local_cnt & 255ULL) == 0)
			atomic_fetch_add(&st->total_read, 256);
	}
	atomic_fetch_add(&st->total_read, local_cnt & 255ULL);
	close(a->fd);
	return NULL;
}

static int tc_stress(const char *dev, int num_w, int num_r, int secs)
{
	struct stress_state *st;
	struct stress_thr_arg *wa, *ra;
	pthread_t *wt, *rt;
	int i, fail = 0;
	uint64_t start_ms, sum_sent = 0, sum_seen = 0, sum_dups = 0, sum_oob = 0;
	uint64_t last_print = 0;

	if (num_w < 1 || num_w > MAX_STRESS_W || num_r < 1 || secs < 1)
		return 1;

	st = calloc(1, sizeof(*st));
	wa = calloc((size_t)num_w, sizeof(*wa));
	ra = calloc((size_t)num_r, sizeof(*ra));
	wt = calloc((size_t)num_w, sizeof(*wt));
	rt = calloc((size_t)num_r, sizeof(*rt));
	if (!st || !wa || !ra || !wt || !rt) {
		free(st); free(wa); free(ra); free(wt); free(rt);
		return 1;
	}

	st->num_w = num_w;
	st->num_r = num_r;
	pthread_mutex_init(&st->acct_lock, NULL);
	for (i = 0; i < num_w; i++)
		tracker_init(&st->tr[i]);

	/* Mo tat ca writer & reader TRUOC khi chay de tranh reader thay EOF som */
	for (i = 0; i < num_w; i++) {
		wa[i].st = st; wa[i].id = i;
		wa[i].fd = open(dev, O_WRONLY);
		if (wa[i].fd < 0) { perror("stress open w"); return 1; }
	}
	for (i = 0; i < num_r; i++) {
		ra[i].st = st; ra[i].id = i;
		ra[i].fd = open(dev, O_RDONLY);
		if (ra[i].fd < 0) { perror("stress open r"); return 1; }
	}

	start_ms = now_ms();
	st->deadline_ms = start_ms + (uint64_t)secs * 1000ULL;
	last_print = start_ms;

	for (i = 0; i < num_r; i++)
		pthread_create(&rt[i], NULL, stress_reader_fn, &ra[i]);
	for (i = 0; i < num_w; i++)
		pthread_create(&wt[i], NULL, stress_writer_fn, &wa[i]);

	while (now_ms() < st->deadline_ms) {
		sleep_ms(1000);
		uint64_t cur = now_ms();
		if (cur - last_print >= 10000ULL) {
			printf("  [progress %llus/%ds] sent~=%llu read~=%llu\n",
			       (unsigned long long)((cur - start_ms) / 1000ULL), secs,
			       (unsigned long long)atomic_load(&st->total_sent),
			       (unsigned long long)atomic_load(&st->total_read));
			fflush(stdout);
			last_print = cur;
		}
	}

	for (i = 0; i < num_w; i++)
		pthread_join(wt[i], NULL);
	for (i = 0; i < num_r; i++)
		pthread_join(rt[i], NULL);

	for (i = 0; i < num_w; i++) {
		sum_sent += st->sent[i];
		sum_seen += st->tr[i].seen;
		sum_dups += st->tr[i].dups;
		sum_oob  += st->tr[i].oob;
		if (st->sent[i] == 0 ||
		    st->tr[i].seen != st->sent[i] ||
		    st->tr[i].dups != 0 ||
		    st->tr[i].oob != 0 ||
		    st->tr[i].max_seq_plus1 != st->sent[i]) {
			fprintf(stderr, "writer %d mismatch: sent=%llu seen=%llu dups=%llu oob=%llu max+1=%llu\n",
				i,
				(unsigned long long)st->sent[i],
				(unsigned long long)st->tr[i].seen,
				(unsigned long long)st->tr[i].dups,
				(unsigned long long)st->tr[i].oob,
				(unsigned long long)st->tr[i].max_seq_plus1);
			fail = 1;
		}
		tracker_free(&st->tr[i]);
	}

	if (atomic_load(&st->write_err) || atomic_load(&st->read_err) ||
	    atomic_load(&st->bad_len) || atomic_load(&st->bad_magic) ||
	    atomic_load(&st->bad_wid) || atomic_load(&st->bad_payload) ||
	    atomic_load(&st->bad_crc) || sum_sent != sum_seen || sum_dups || sum_oob)
		fail = 1;

	printf("stress %dW/%dR %ds: sent=%llu seen=%llu (%llu bytes) dups=%llu oob=%llu "
	       "werr=%llu rerr=%llu bad_len=%llu bad_magic=%llu bad_wid=%llu bad_payload=%llu bad_crc=%llu\n",
	       num_w, num_r, secs,
	       (unsigned long long)sum_sent,
	       (unsigned long long)sum_seen,
	       (unsigned long long)(sum_seen * PKT_SIZE),
	       (unsigned long long)sum_dups,
	       (unsigned long long)sum_oob,
	       (unsigned long long)atomic_load(&st->write_err),
	       (unsigned long long)atomic_load(&st->read_err),
	       (unsigned long long)atomic_load(&st->bad_len),
	       (unsigned long long)atomic_load(&st->bad_magic),
	       (unsigned long long)atomic_load(&st->bad_wid),
	       (unsigned long long)atomic_load(&st->bad_payload),
	       (unsigned long long)atomic_load(&st->bad_crc));

	pthread_mutex_destroy(&st->acct_lock);
	free(st); free(wa); free(ra); free(wt); free(rt);
	return fail;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <tc> [args...]\n", argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "lseek_cap") == 0 && argc == 4)
		return tc_lseek_cap(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "isolation") == 0 && argc == 5)
		return tc_isolation(argv[2], argv[3], strtoul(argv[4], NULL, 10));
	if (strcmp(argv[1], "read_fifo") == 0 && argc == 3)
		return tc_read_fifo(argv[2]);
	if (strcmp(argv[1], "read_block") == 0 && argc == 3)
		return tc_read_block(argv[2]);
	if (strcmp(argv[1], "read_eof") == 0 && argc == 3)
		return tc_read_eof(argv[2]);
	if (strcmp(argv[1], "write_partial") == 0 && argc == 4)
		return tc_write_partial(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "write_block") == 0 && argc == 4)
		return tc_write_block(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "write_atomic64") == 0 && argc == 4)
		return tc_write_atomic64(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "nonblock") == 0 && argc == 4)
		return tc_nonblock(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "signal") == 0 && argc == 4)
		return tc_signal(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "efault") == 0 && argc == 3)
		return tc_efault(argv[2]);
	if (strcmp(argv[1], "poll") == 0 && argc == 4)
		return tc_poll(argv[2], strtoul(argv[3], NULL, 10));
	if (strcmp(argv[1], "hold_open") == 0 && argc == 5)
		return cmd_hold_open(argv[2], argv[3], argv[4]);
	if (strcmp(argv[1], "stress") == 0 && argc == 6)
		return tc_stress(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));

	fprintf(stderr, "Unknown command or wrong args: %s\n", argv[1]);
	return 2;
}
