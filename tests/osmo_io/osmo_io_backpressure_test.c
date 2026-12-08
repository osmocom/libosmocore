/*
 * (C) 2026 by sysmocom s.f.m.c GmbH <info@sysmocom.de>
 * Author: Vadim Yanitskiy <vyanitskiy@sysmocom.de>
 *
 * All Rights Reserved
 *
 * SPDX-License-Identifier: GPL-2.0+
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#define _GNU_SOURCE
#include <fcntl.h>

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <errno.h>

#include <osmocom/core/application.h>
#include <osmocom/core/logging.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/osmo_io.h>
#include <osmocom/core/select.h>
#include <osmocom/core/utils.h>

#include "config.h"

#define TEST_START() printf("Running %s\n", __func__)

static void *ctx = NULL;

/* The exact way the kernel splits the stream into (partial) writes depends on
 * the socket buffer accounting, which differs between architectures (e.g.
 * sizeof(struct sk_buff) on 32-bit vs 64-bit), kernel versions and osmo_io
 * backends.  Hence we must not print the per-write return values; instead we
 * record what was queued, what was reported as written and what was received
 * by the peer, and verify that all three match at the end. */
#define STREAM_BUF_SIZE (32 * 1024)

static uint8_t tx_buf[STREAM_BUF_SIZE];	/* data queued via osmo_iofd_write_msgb() */
static size_t tx_len;
static uint8_t rx_buf[STREAM_BUF_SIZE];	/* data received by the peer */
static size_t rx_len;
static size_t bytes_written;		/* sum of rc reported via write_cb */

static void file_write_cb(struct osmo_io_fd *iofd, int rc, struct msgb *msg)
{
	if (rc < 0) {
		printf("%s: write() returned rc=%d (%s)\n",
		       osmo_iofd_get_name(iofd), rc, strerror(-rc));
		return;
	}

	OSMO_ASSERT(msg != NULL);
	OSMO_ASSERT(rc <= msgb_length(msg));
	OSMO_ASSERT(bytes_written + rc <= tx_len);

	/* Completions must be reported in order, for the data we queued */
	if (memcmp(msgb_data(msg), &tx_buf[bytes_written], rc) != 0) {
		printf("%s: write_cb data mismatch at offset %zu (rc=%d)\n",
		       osmo_iofd_get_name(iofd), bytes_written, rc);
	}

	bytes_written += rc;
}

static void enqueue_msg(struct osmo_io_fd *iofd, size_t len, uint8_t pattern)
{
	struct msgb *msg;
	int rc;

	OSMO_ASSERT(tx_len + len <= sizeof(tx_buf));

	msg = msgb_alloc(len, "qmsg");
	OSMO_ASSERT(msg != NULL);
	memset(msgb_put(msg, len), pattern, len);

	rc = osmo_iofd_write_msgb(iofd, msg);
	if (rc < 0) {
		printf("osmo_iofd_write_msgb() failed: rc=%d\n", rc);
		msgb_free(msg);
		return;
	}

	memset(&tx_buf[tx_len], pattern, len);
	tx_len += len;
}

/* Read up to max_len bytes from the peer's end of the socketpair */
static ssize_t drain(int fd, size_t max_len)
{
	ssize_t rc;

	OSMO_ASSERT(rx_len + max_len <= sizeof(rx_buf));
	rc = read(fd, &rx_buf[rx_len], max_len);
	if (rc > 0)
		rx_len += rc;
	return rc;
}

/* Test osmo_io behavior under network backpressure conditions.
 * Simulates a scenario where an application sends data faster than the peer
 * can consume it, causing the OS socket buffers to fill up and creating
 * backpressure. Tests that osmo_io correctly handles internal message queueing
 * when write operations return EAGAIN, and properly drains the queue when
 * the backpressure clears. Uses multiple I/O buffers to exercise the
 * dequeue fill-up logic that attempts to merge multiple queued messages. */
static void test_backpressure_queue_handling(void)
{
	struct osmo_io_ops ioops;
	struct osmo_io_fd *iofd;
	bool emptied = false;
	int fd[2] = { 0, 0 };
	int rc;

	TEST_START();

	printf("Testing backpressure scenario with queue management\n");

	/* Create a socketpair */
	rc = socketpair(AF_UNIX, SOCK_STREAM, 0, fd);
	OSMO_ASSERT(rc == 0);

	/* Make both ends non-blocking */
	rc = fcntl(fd[0], F_SETFL, O_NONBLOCK);
	OSMO_ASSERT(rc == 0);
	rc = fcntl(fd[1], F_SETFL, O_NONBLOCK);
	OSMO_ASSERT(rc == 0);

	/* Set small socket buffer to force queueing */
	int sndbuf = 1024;
	rc = setsockopt(fd[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	if (rc < 0)
		printf("Warning: failed to set SO_SNDBUF: %s\n", strerror(errno));

	/* Set up iofd with multiple write buffers to enable fill-up logic */
	ioops = (struct osmo_io_ops){ .write_cb = file_write_cb };
	iofd = osmo_iofd_setup(ctx, fd[1], "backpressure_test", OSMO_IO_FD_MODE_READ_WRITE, &ioops, NULL);
	OSMO_ASSERT(iofd);

	/* Use multiple buffers to enable dequeue fill-up logic */
	rc = osmo_iofd_set_io_buffers(iofd, OSMO_IO_OP_WRITE, 8);
	OSMO_ASSERT(rc == 0);

	osmo_iofd_register(iofd, fd[1]);

	printf("Queueing messages to simulate network backpressure\n");
	tx_len = rx_len = bytes_written = 0;

	for (int i = 0; i < 10; i++) {
		/* Add a message */
		enqueue_msg(iofd, 1024, 0xAA + (i % 16));

		/* Process events with explicit timeout */
		for (int j = 0; j < 3; j++)
			osmo_select_main(1);

		/* Drain to prevent saturation */
		if (i % 3 == 0)
			drain(fd[0], 512);

		/* Add small delay to prevent overwhelming */
		usleep(5000);  /* 5ms */
	}

	/* Add varied message sizes */

	/* Add tiny messages that might create partially-filled msghdrs */
	for (int i = 0; i < 10; i++)
		enqueue_msg(iofd, 50, 0xBB + i);

	/* Add medium messages */
	for (int i = 0; i < 10; i++)
		enqueue_msg(iofd, 500, 0xCC + i);

	/* Add large messages */
	for (int i = 0; i < 5; i++)
		enqueue_msg(iofd, 1500, 0xDD + i);

	printf("Queueing messages completed: %zu bytes\n", tx_len);

	/* Controlled draining to trigger dequeue with fill-up logic */
	for (int iteration = 0; iteration < 500; iteration++) {
		/* Drain TINY amounts to slowly unblock writes */
		drain(fd[0], 512);

		/* Process events to trigger dequeue operations */
		for (int j = 0; j < 3; j++)
			osmo_select_main(1);

		/* Are we done yet? */
		if (osmo_iofd_txqueue_len(iofd) == 0 && bytes_written == tx_len) {
			emptied = true;
			break;
		}

		usleep(1000);  /* 1ms delay to control rate */
	}

	printf("Queue emptied: %s\n", emptied ? "yes" : "no");

	/* Read whatever is still pending in the socket buffer */
	while (drain(fd[0], 512) > 0)
		;

	printf("Final: queue_len=%u\n", osmo_iofd_txqueue_len(iofd));
	printf("Bytes queued=%zu, written=%zu, received=%zu\n",
	       tx_len, bytes_written, rx_len);
	printf("Received data %s queued data\n",
	       (rx_len == tx_len && memcmp(rx_buf, tx_buf, tx_len) == 0) ?
	       "matches" : "DOES NOT match");

	/* Clean up */
	osmo_iofd_free(iofd);
	close(fd[0]);

	for (int i = 0; i < 128; i++)
		osmo_select_main(1);
}

int main(int argc, char **argv)
{
	ctx = talloc_named_const(NULL, 0, __FILE__);
	osmo_init_logging2(ctx, NULL);

	test_backpressure_queue_handling();

	return EXIT_SUCCESS;
}
