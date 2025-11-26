// go:build ignore

/*
 * TCP connection tracking eBPF kernel program written in CO-RE syntax.
 * Inspired from:
 *   https://www.datadoghq.com/blog/ebpf-guide/
 *   (linked to https://github.com/DataDog/ebpf-training/tree/main/workshop1 )
 * (written using BCC syntax and the deprecated https://github.com/iovisor/gobpf userspace library)
 * and migrated by Francesco Montorsi to:
 *   CO-RE syntax
 *   libbpf semantics
 *
 * Author: fmontorsi (and datadog blog authors!)
 * Created: Dec 2023
 */

#include "vmlinux.h" // from "bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h"

// from libbpf-devel
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// shared kernel/user mode structures
#include "tcptracker_commons.h"

//------------------------------------------------------------------------------
// LICENSE
//------------------------------------------------------------------------------

char LICENSE[] SEC("license") = "GPL";

//------------------------------------------------------------------------------
// Connection-Tracking Maps
//------------------------------------------------------------------------------

// A map of the active connections. The name of the map is conn_info_map
// the key is of type uint64_t, the value is of type struct conn_info_t,
// and the map won't be bigger than 128KB.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, u64);
    __type(value, struct conn_info_t);
} conn_info_map SEC(".maps");

//------------------------------------------------------------------------------
// Helper maps that will help us cache the input arguments of the syscalls
// between the entry hook and the return hook.
// These maps are NOT meant to be used from OUTSIDE the kernel program.
//------------------------------------------------------------------------------
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u64);
    __type(value, struct accept_args_t);
} active_accept_args_map SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, struct data_args_t);
} active_write_args_map SEC(".maps");

// Helper map to store read syscall arguments between entry and exit hooks.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, struct data_args_t);
} active_read_args_map SEC(".maps");

// An helper map to store close syscall arguments between entry and exit syscalls.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, struct close_args_t);
} active_close_args_map SEC(".maps");

//------------------------------------------------------------------------------
// Ring buffers to send data to userspace
// These ring buffers are meant to be used by the USERSPACE portion of the
// traffic tap to actually get notifications about events and tapped traffic.
//------------------------------------------------------------------------------

// Perf buffer to send to the user-mode the data events.
struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32)); // pointer to the struct socket_traffic_event_t that's ready to read
} socket_traffic_events SEC(".maps");

// A perf buffer that allows us send events from kernel to user mode.
// This perf buffer is dedicated for special type of events - open events.
struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} socket_open_events SEC(".maps");

// Perf buffer to send to the user-mode the close events.
struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} socket_close_events SEC(".maps");

//------------------------------------------------------------------------------
// Per-cpu array used as memory backing store
//------------------------------------------------------------------------------

struct
{
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1); // 1 single entry for each CPU where the kernel runs
    __type(key, u32);
    __type(value, struct socket_traffic_event_t); // the entry is able to store up to MAX_MSG_SIZE bytes of actual traffic
} socket_data_event_buffer_heap SEC(".maps");

//------------------------------------------------------------------------------
// Global stats
//------------------------------------------------------------------------------

enum
{
    EBPF_TAP_ERR_TOO_LARGE_PAYLOAD,
    EBPF_TAP_ERR_FAILED_READING_USERSPACE_BUFFER,
    EBPF_TAP_ERR_FAILED_SENDING_USERSPACE_BUFFER,
    EBPF_TAP_ERR_MAX
};

uint64_t g_stats[EBPF_TAP_ERR_MAX] = {};

//------------------------------------------------------------------------------
// Helper functions
//------------------------------------------------------------------------------

// Generates a unique identifier using a tgid (Thread Global ID) and a fd (File Descriptor).
static __inline uint64_t gen_tgid_fd(uint32_t tgid, int fd)
{
    return ((uint64_t)tgid << 32) | (uint32_t)fd;
}

static __inline bool is_whitelisted_ip(struct sockaddr_in *addr)
{
    // FIXME FIXME
    // we have an hardcoded 172.16.57.0/24 rule to whitelist IPs:
    uint32_t ip = addr->sin_addr.s_addr;    // value to check in BIG endian
    uint32_t whitelist_subnet = 0x003910ac; // this is 172.16.57.0 in BIG endian
    uint32_t netmask = 0x00FFFFFF;          // network ip subnet mask in BIG endian

    bool is_whitelisted = (whitelist_subnet & netmask) == (ip & netmask);
    bpf_printk("=== checking IP %08x against %08x: %d ===", ip, whitelist_subnet, is_whitelisted);
    return is_whitelisted;
}

// An helper function that checks if the syscall finished successfully and if it did
// saves the new connection in a dedicated map of connections
static __inline void process_syscall_accept(struct pt_regs *ctx, uint64_t pid_tgid, const struct accept_args_t *args)
{
    // Extracting the return code, and checking if it represent a failure,
    // if it does, we abort the as we have nothing to do.
    int ret_fd = PT_REGS_RC(ctx);
    if (ret_fd <= 0)
    {
        return;
    }
    if (args == NULL)
    {
        return;
    }

    struct conn_info_t conn_info = {};
    uint32_t userspace_pid = pid_tgid >> 32;
    conn_info.conn_id.pid = userspace_pid;
    conn_info.conn_id.fd = ret_fd;
    conn_info.conn_id.tsid = bpf_ktime_get_ns();

    struct sockaddr_in *paddr = (struct sockaddr_in *)args->addr;
    struct sockaddr_in safe_addr;
    bpf_probe_read(&safe_addr, sizeof(safe_addr), paddr);

    if (is_whitelisted_ip(&safe_addr))
    {
        conn_info.is_whitelisted = true;
    }

    // Saving the connection info in a global map, so in the other syscalls
    // (read, write and close) we will be able to know that we have seen
    // the connection
    uint64_t pid_fd = ((uint64_t)userspace_pid << 32) | (uint32_t)ret_fd;
    bpf_map_update_elem(&conn_info_map, &pid_fd, &conn_info, 0 /* flags */);

    // Sending an open event to the user mode, to let the user mode know that we
    // have identified a new connection.
    if (args && conn_info.is_whitelisted)
    {
        struct socket_open_event_t open_event = {};
        open_event.timestamp_ns = bpf_ktime_get_ns();
        open_event.conn_id = conn_info.conn_id;
        open_event.addr = safe_addr;

        bpf_perf_event_output(ctx, &socket_open_events, BPF_F_CURRENT_CPU, &open_event, sizeof(struct socket_open_event_t));
    }
}

static __inline void process_syscall_close(struct pt_regs *ctx, uint64_t id,
                                           const struct close_args_t *close_args)
{
    int ret_val = PT_REGS_RC(ctx);
    if (ret_val < 0)
    {
        return;
    }

    uint32_t tgid = id >> 32;
    uint64_t tgid_fd = gen_tgid_fd(tgid, close_args->fd);

    struct conn_info_t *conn_info = bpf_map_lookup_elem(&conn_info_map, &tgid_fd);
    if (conn_info == NULL || !conn_info->is_whitelisted)
    {
        // The FD being closed does not represent an IPv4 socket FD.
        return;
    }

    // Send to the user mode an event indicating the connection was closed.
    struct socket_close_event_t close_event = {};
    close_event.timestamp_ns = bpf_ktime_get_ns();
    close_event.conn_id = conn_info->conn_id;
    close_event.rd_bytes = conn_info->rd_bytes;
    close_event.wr_bytes = conn_info->wr_bytes;
    bpf_perf_event_output(ctx, &socket_close_events, BPF_F_CURRENT_CPU, &close_event, sizeof(struct socket_close_event_t));

    // Remove the connection from the mapping.
    bpf_map_delete_elem(&conn_info_map, &tgid_fd);
}

static __inline bool is_http_connection(struct conn_info_t *conn_info, const char *unsafe_payload_ptr, size_t count)
{
    // If the connection was already identified as HTTP connection, no need to re-check it.
    if (conn_info->is_http)
    {
        return true;
    }

    // The minimum length of http request or response.
    if (count < 16)
    {
        return false;
    }

    char payload[8];
    bpf_probe_read_user(&payload[0], 8, unsafe_payload_ptr);

    bool res = false;
    if (payload[0] == 'H' && payload[1] == 'T' && payload[2] == 'T' && payload[3] == 'P')
    {
        res = true;
    }
    if (payload[0] == 'G' && payload[1] == 'E' && payload[2] == 'T')
    {
        res = true;
    }
    if (payload[0] == 'P' && payload[1] == 'O' && payload[2] == 'S' && payload[3] == 'T')
    {
        res = true;
    }

    if (res)
    {
        conn_info->is_http = true;
    }

    return res;
}

#if 0 // fmon: Jan 2024: still having troubles with eBPF verifier on these helpers
static __inline void perf_submit_buf(struct pt_regs *ctx, const enum traffic_direction_t direction,
                                     const char *buf, size_t buf_size, size_t offset,
                                     struct conn_info_t *conn_info,
                                     struct socket_traffic_event_t *event)
{
    switch (direction)
    {
    case kEgress:
        event->attr.pos = conn_info->wr_bytes + offset;
        break;
    case kIngress:
        event->attr.pos = conn_info->rd_bytes + offset;
        break;
    }

    // Note that buf_size_minus_1 will be positive due to the if-statement above.
    size_t buf_size_minus_1 = buf_size - 1;

    // Clang is too smart for us, and tries to remove some of the obvious hints we are leaving for the
    // BPF verifier. So we add this NOP volatile statement, so clang can't optimize away some of our
    // if-statements below.
    // By telling clang that buf_size_minus_1 is both an input and output to some black box assembly
    // code, clang has to discard any assumptions on what values this variable can take.
    asm volatile("" : "+r"(buf_size_minus_1) :);

    buf_size = buf_size_minus_1 + 1;

    // 4.14 kernels reject bpf_probe_read with size that they may think is zero.
    // Without the if statement, it somehow can't reason that the bpf_probe_read is non-zero.
    size_t amount_copied = 0;
    if (buf_size_minus_1 < MAX_MSG_SIZE)
    {
        bpf_probe_read(&event->msg, buf_size, buf);
        amount_copied = buf_size;
    }
    else
    {
        bpf_probe_read(&event->msg, MAX_MSG_SIZE, buf);
        amount_copied = MAX_MSG_SIZE;
    }

    // If-statement is redundant, but is required to keep the 4.14 verifier happy.
    if (amount_copied > 0)
    {
        event->attr.msg_size = amount_copied;

        bpf_perf_event_output(ctx, &socket_traffic_events, BPF_F_CURRENT_CPU, event, sizeof(event->attr) + amount_copied);
    }
}

// perf_submit_wrapper is an helper function that splits the given buffer to several chunks if it is too large
static __inline void perf_submit_wrapper(struct pt_regs *ctx,
                                         const enum traffic_direction_t direction, const char *unsafe_user_buffer,
                                         const size_t buf_size, struct conn_info_t *conn_info,
                                         struct socket_traffic_event_t *event)
{
    int bytes_sent = 0;
    unsigned int i;
#pragma unroll
    for (i = 0; i < CHUNK_LIMIT; ++i)
    {
        const int bytes_remaining = buf_size - bytes_sent;
        if (bytes_remaining < 0)
            return;

        const size_t current_size = (bytes_remaining > MAX_MSG_SIZE && (i != CHUNK_LIMIT - 1)) ? MAX_MSG_SIZE : bytes_remaining;
        perf_submit_buf(ctx, direction, buf + bytes_sent, current_size, bytes_sent, conn_info, event);
        bytes_sent += current_size;
        if (buf_size == bytes_sent)
        {
            return;
        }
    }
}
#endif

static inline __attribute__((__always_inline__)) void process_data(struct pt_regs *ctx, uint64_t id,
                                                                   enum traffic_direction_t direction,
                                                                   const struct data_args_t *args, ssize_t bytes_count)
{
    const char *args_buf = (const char *)args->buf;

    // Always check access to pointer before accessing them.
    if (args_buf == NULL)
    {
        return;
    }

    // For read and write syscall, the return code is the number of bytes written or read, so zero means nothing
    // was written or read, and negative means that the syscall failed. Anyhow, we have nothing to do with that syscall.
    if (bytes_count <= 0)
    {
        return;
    }

    // Currently we do not handle
    if (bytes_count >= MAX_MSG_SIZE)
    {
        g_stats[EBPF_TAP_ERR_TOO_LARGE_PAYLOAD]++;
        return;
    }

    uint32_t pid = id >> 32;
    uint64_t pid_fd = ((uint64_t)pid << 32) | (uint32_t)args->fd;

    struct conn_info_t *conn_info = bpf_map_lookup_elem(&conn_info_map, &pid_fd);
    if (conn_info == NULL)
    {
        // The FD being read/written does not represent an IPv4 socket FD.
        return;
    }
    // Check if the connection is already HTTP, or check if that's a new connection, check protocol and return true if that's HTTP.
    if (is_http_connection(conn_info, args_buf, bytes_count))
    {
        if (conn_info->is_whitelisted)
        {
            bpf_printk("=== process_data found data for new/existing HTTP connection in whitelist IP range ===");

            // allocate new event off the eBPF map that we use as "memory backing store"
            // Since eBPF programs are never preempted during their execution, storing those in a per-cpu map is
            // safe and can never lead to race conditions or corrupted data.
            uint32_t kZero = 0;
            struct socket_traffic_event_t *event = bpf_map_lookup_elem(&socket_data_event_buffer_heap, &kZero);
            if (event == NULL)
            {
                return;
            }

            // Fill the metadata of the data event.
            u64 tosend_sz = sizeof(event->attr) + bytes_count;
            event->attr.timestamp_ns = bpf_ktime_get_ns();
            event->attr.direction = direction;
            event->attr.conn_id = conn_info->conn_id;
            event->attr.msg_size = bytes_count;

            switch (direction)
            {
            case kEgress:
                conn_info->wr_bytes += bytes_count;
                break;
            case kIngress:
                conn_info->rd_bytes += bytes_count;
                break;
            }

            // chunked-write is disabled for now:
            // perf_submit_wrapper(ctx, direction, args->buf, bytes_count, conn_info, event);

            // send all in one go:
            if (bpf_probe_read_user(&event->msg, bytes_count, args_buf) == 0)
            {
                long ret = bpf_perf_event_output(ctx, &socket_traffic_events, BPF_F_CURRENT_CPU, event, tosend_sz);
                if (ret == 0)
                    bpf_printk("=== process_data submitted payload to userspace ===");
                else
                {
                    bpf_printk("=== failed sending buffer of size %u: %d ===", tosend_sz, ret);
                    g_stats[EBPF_TAP_ERR_FAILED_SENDING_USERSPACE_BUFFER]++;
                }
            }
            else
            {
                bpf_printk("=== failed reading buffer ===");
                g_stats[EBPF_TAP_ERR_FAILED_READING_USERSPACE_BUFFER]++;
            }
        }
    }
}

//------------------------------------------------------------------------------
// Hooks
//------------------------------------------------------------------------------

SEC("ksyscall/accept")
int BPF_KPROBE_SYSCALL(fmon_accept, int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Keep the addr in a map to use during the exit method.
    struct accept_args_t accept_args = {};
    accept_args.addr = (uintptr_t)addr;
    bpf_map_update_elem(&active_accept_args_map, &id, &accept_args, 0 /* flags */);
    ////bpf_printk("=== accept ===");

    return 0;
}

SEC("kretsyscall/accept")
int BPF_KRETPROBE(fmon_accept_exit, long ret)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Pulling the addr from the map.
    struct accept_args_t *accept_args = bpf_map_lookup_elem(&active_accept_args_map, &id);
    if (accept_args != NULL)
    {
        process_syscall_accept(ctx, id, accept_args);
        /// bpf_printk("=== accept_exit ===");
    }

    bpf_map_delete_elem(&active_accept_args_map, &id);
    return 0;
}

SEC("ksyscall/accept4")
int BPF_KPROBE_SYSCALL(fmon_accept4, int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Keep the addr in a map to use during the exit method.
    struct accept_args_t accept_args = {};
    accept_args.addr = (uintptr_t)addr;
    bpf_map_update_elem(&active_accept_args_map, &id, &accept_args, 0 /* flags */);
    /// bpf_printk("=== accept4 ===");// warning: very verbose

    return 0;
}

SEC("kretsyscall/accept4")
int BPF_KRETPROBE(fmon_accept4_exit, long ret)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Pulling the addr from the map.
    struct accept_args_t *accept_args = bpf_map_lookup_elem(&active_accept_args_map, &id);
    if (accept_args != NULL)
    {
        process_syscall_accept(ctx, id, accept_args);
        /// bpf_printk("=== accept4_exit ==="); // warning: very verbose
    }

    bpf_map_delete_elem(&active_accept_args_map, &id);
    return 0;
}

// signature:
// int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
SEC("ksyscall/connect")
int BPF_KPROBE_SYSCALL(fmon_connect, int sockfd, struct sockaddr *addr, socklen_t addrlen)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Keep the addr in a map to use during the exit method.
    struct accept_args_t connect_args = {};
    connect_args.addr = (uintptr_t)addr;
    bpf_map_update_elem(&active_accept_args_map, &id, &connect_args, 0 /* flags */);
    /// bpf_printk("=== connect ===");// warning: very verbose

    return 0;
}

SEC("kretsyscall/connect")
int BPF_KRETPROBE(fmon_connect_exit, long ret)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Pulling the addr from the map.
    struct accept_args_t *connect_args = bpf_map_lookup_elem(&active_accept_args_map, &id);
    if (connect_args != NULL)
    {
        process_syscall_accept(ctx, id, connect_args);
        /// bpf_printk("=== connect_exit ==="); // warning: very verbose
    }

    bpf_map_delete_elem(&active_accept_args_map, &id);
    return 0;
}

// original signature: ssize_t write(int fd, const void *buf, size_t count);
SEC("ksyscall/write")
int BPF_KPROBE_SYSCALL(fmon_write, int fd, char *buf, size_t count)
{
    uint64_t id = bpf_get_current_pid_tgid();

    struct data_args_t write_args = {};
    write_args.fd = fd;
    write_args.buf = (uintptr_t)buf;
    bpf_map_update_elem(&active_write_args_map, &id, &write_args, 0 /* flags */);

    return 0;
}

SEC("kretsyscall/write")
int BPF_KRETPROBE(fmon_write_exit, long ret)
{
    uint64_t id = bpf_get_current_pid_tgid();
    ssize_t bytes_count = PT_REGS_RC(ctx); // Also stands for return code.

    // Unstash arguments, and process syscall.
    struct data_args_t *write_args = bpf_map_lookup_elem(&active_write_args_map, &id);
    if (write_args != NULL)
    {
        // bpf_printk("=== fmon_write_exit pid=%u, bytes=%u ===", id, bytes_count);
        process_data(ctx, id, kEgress, write_args, bytes_count);
    }

    // asm volatile("" : "+r"(x) :);
    bpf_map_delete_elem(&active_write_args_map, &id);
    return 0;
}

// original signature: ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen);
SEC("ksyscall/sendto")
int BPF_KPROBE_SYSCALL(fmon_sendto, int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr /*, socklen_t addrlen */)
{
    uint64_t id = bpf_get_current_pid_tgid();

    struct data_args_t write_args = {};
    write_args.fd = sockfd;
    write_args.buf = (uintptr_t)buf;
    bpf_map_update_elem(&active_write_args_map, &id, &write_args, 0 /* flags */);

    return 0;
}

SEC("kretsyscall/sendto")
int BPF_KRETPROBE(fmon_sendto_exit, long ret)
{
    uint64_t id = bpf_get_current_pid_tgid();
    ssize_t bytes_count = PT_REGS_RC(ctx); // Also stands for return code.

    // Unstash arguments, and process syscall.
    struct data_args_t *write_args = bpf_map_lookup_elem(&active_write_args_map, &id);
    if (write_args != NULL && write_args->buf != 0)
    {
        // bpf_printk("=== fmon_sendto_exit pid=%u, bytes=%u ===", id, bytes_count);
        process_data(ctx, id, kEgress, write_args, bytes_count);
    }
    bpf_map_delete_elem(&active_write_args_map, &id);
    return 0;
}

#if 0 // not needed for now

// original signature: ssize_t read(int fd, void *buf, size_t count);
int syscall__probe_entry_read(struct pt_regs *ctx, int fd, char *buf, size_t count)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // Stash arguments.
    struct data_args_t read_args = {};
    read_args.fd = fd;
    read_args.buf = buf;
    active_read_args_map.update(&id, &read_args);

    return 0;
}

int syscall__probe_ret_read(struct pt_regs *ctx)
{
    uint64_t id = bpf_get_current_pid_tgid();

    // The return code the syscall is the number of bytes read as well.
    ssize_t bytes_count = PT_REGS_RC(ctx);
    struct data_args_t *read_args = active_read_args_map.lookup(&id);
    if (read_args != NULL)
    {
        // kIngress is an enum value that let's the process_data function
        // to know whether the input buffer is incoming or outgoing.
        process_data(ctx, id, kIngress, read_args, bytes_count);
    }

    active_read_args_map.delete(&id);
    return 0;
}

#endif

// original signature: int close(int fd)

SEC("ksyscall/close")
int BPF_KPROBE_SYSCALL(fmon_close, int fd)
{
    uint64_t id = bpf_get_current_pid_tgid();
    struct close_args_t close_args;
    close_args.fd = fd;

    bpf_map_update_elem(&active_close_args_map, &id, &close_args, 0 /* flags */);

    return 0;
}

SEC("kretsyscall/close")
int BPF_KRETPROBE(fmon_close_exit)
{
    uint64_t id = bpf_get_current_pid_tgid();
    const struct close_args_t *close_args = bpf_map_lookup_elem(&active_close_args_map, &id);
    if (close_args != NULL)
    {
        process_syscall_close(ctx, id, close_args);
    }

    bpf_map_delete_elem(&active_close_args_map, &id);
    return 0;
}
