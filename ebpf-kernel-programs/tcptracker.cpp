/*
 * TcpTracker USERSPACE loader
 *
 * This is a sample program written in C++, intended just to be a small demo program
 * that
 *   - loads the eBPF kernel programs
 *   - prints on the screen some info about each tracked HTTP connection
 * The "full featured" userspace program is written in golang (look into this same repository)
 *
 * Author: fmontorsi
 * Created: Dec 2023
 */

#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <netinet/in.h>

#include "tcptracker_commons.h"
#include "tcptracker.skel.h"

//------------------------------------------------------------------------------
// Helpers
//------------------------------------------------------------------------------

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level >= LIBBPF_DEBUG)
		return 0;

	return vfprintf(stderr, format, args);
}

//------------------------------------------------------------------------------
// SocketCreationHandler
//------------------------------------------------------------------------------

class SocketCreationHandler
{
public:
	SocketCreationHandler(struct tcptracker_bpf *skel)
	{
		m_perf_buf = perf_buffer__new(bpf_map__fd(skel->maps.socket_open_events), 8 /* num pages allocated for each CPU perfbuff */,
									  SocketCreationHandler::handle_event, SocketCreationHandler::lost_event,
									  NULL /* ctx */, NULL /* options */);
		if (!m_perf_buf)
		{
			fprintf(stderr, "Failed to create ring buffer\n");
			exit(1);
		}
	}
	~SocketCreationHandler()
	{
		perf_buffer__free(m_perf_buf);
	}

	static void handle_event(void *ctx, int cpu, void *data, __u32 data_sz)
	{
		struct socket_open_event_t *m = (struct socket_open_event_t *)data;

		// printf("%-6d %-6d %-16s %-16s %s\n", m->pid, m->uid, m->command, m->path, m->message);
		printf("socket_open_event -- timestamp=%6lu pid=%d\n", m->timestamp_ns, m->conn_id.pid);
	}

	static void lost_event(void *ctx, int cpu, __u64 data_sz)
	{
		printf("socket_open_event -- lost event\n");
	}

	void poll()
	{
		int err = perf_buffer__poll(m_perf_buf, 100 /* timeout, ms */);

		// Ctrl-C gives -EINTR
		if (err == -EINTR)
		{
			return;
		}
		if (err < 0)
		{
			printf("Error polling perf buffer: %d\n", err);
		}
	}

private:
	struct perf_buffer *m_perf_buf = NULL;
};

//------------------------------------------------------------------------------
// SocketTrafficHandler
//------------------------------------------------------------------------------

class SocketTrafficHandler
{
public:
	SocketTrafficHandler(struct tcptracker_bpf *skel)
	{
		m_perf_buf = perf_buffer__new(bpf_map__fd(skel->maps.socket_traffic_events), 8 /* num pages allocated for each CPU perfbuff */,
									  SocketTrafficHandler::handle_event, SocketTrafficHandler::lost_event,
									  NULL /* ctx */, NULL /* options */);
		if (!m_perf_buf)
		{
			fprintf(stderr, "Failed to create ring buffer\n");
			exit(1);
		}
	}
	~SocketTrafficHandler()
	{
		perf_buffer__free(m_perf_buf);
	}

	static void handle_event(void *ctx, int cpu, void *data, __u32 data_sz)
	{
		struct socket_traffic_event_t *m = (struct socket_traffic_event_t *)data;

		// printf("%-6d %-6d %-16s %-16s %s\n", m->pid, m->uid, m->command, m->path, m->message);
		printf("socket_traffic_event_t -- timestamp=%6lu pid=%d bytes=%u\n", m->attr.timestamp_ns, m->attr.conn_id.pid, m->attr.msg_size);
	}

	static void lost_event(void *ctx, int cpu, __u64 data_sz)
	{
		printf("socket_traffic_event_t -- lost event\n");
	}

	void poll()
	{
		int err = perf_buffer__poll(m_perf_buf, 100 /* timeout, ms */);

		// Ctrl-C gives -EINTR
		if (err == -EINTR)
		{
			return;
		}
		if (err < 0)
		{
			printf("Error polling perf buffer: %d\n", err);
		}
	}

private:
	struct perf_buffer *m_perf_buf = NULL;
};

//------------------------------------------------------------------------------
// main
//------------------------------------------------------------------------------

int main()
{
	struct tcptracker_bpf *skel;
	int err;

	libbpf_set_print(libbpf_print_fn);

	skel = tcptracker_bpf__open_and_load();
	if (!skel)
	{
		printf("Failed to open/load eBPF kernel program\n");
		return 1;
	}

	err = tcptracker_bpf__attach(skel);
	if (err)
	{
		fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
		tcptracker_bpf__destroy(skel);
		return 1;
	}

	{
		SocketCreationHandler socket_creation_handler(skel);
		SocketTrafficHandler socket_traffic_handler(skel);
		while (true)
		{
			// FIXME: please note that double-polling on the 2 perf buffers is inefficient and is done just for the sake of the example
			// an optimized approach is of course to epoll_wait() for all file descriptors simultaneously!!!
			socket_creation_handler.poll();
			socket_traffic_handler.poll();
		}
	}

	tcptracker_bpf__destroy(skel);
	return -err;
}
