#pragma once

// Defines

#define socklen_t size_t

// Data buffer message size. BPF can submit at most this amount of data to a perf buffer.
// Kernel size limit is 32KiB. See https://github.com/iovisor/bcc/issues/2519 for more details.
#define MAX_MSG_SIZE 30720 // 30KiB

// This defines how many chunks a perf_submit can support.
// This applies to messages that are over MAX_MSG_SIZE,
// and effectively makes the maximum message size to be CHUNK_LIMIT*MAX_MSG_SIZE.
#define CHUNK_LIMIT 4

enum traffic_direction_t
{
    kEgress,
    kIngress,
};

// Structs

// A struct representing a unique ID that is composed of the pid, the file
// descriptor and the creation time of the struct.
struct conn_id_t
{
    // Process ID
    uint32_t pid;
    // The file descriptor to the opened network connection.
    int32_t fd;
    // Timestamp at the initialization of the struct.
    uint64_t tsid;
};

// This struct contains information collected when a connection is established,
// via an accept4() syscall.
struct conn_info_t
{
    // Connection identifier.
    struct conn_id_t conn_id;

    // The number of bytes written/read on this connection.
    int64_t wr_bytes;
    int64_t rd_bytes;

    // A flag indicating we identified the connection as HTTP.
    bool is_http;

    // A flag indicating the IP address of the connection is in the WHITELIST
    bool is_whitelisted;
};

// An helper struct that hold the addr argument of the syscall.
struct accept_args_t
{
    // struct sockaddr_in *addr;   // we cannot use pointers like this with bpf2go... see https://github.com/cilium/ebpf/issues/1064
    uintptr_t addr;
};

// An helper struct to cache input argument of read/write syscalls between the
// entry hook and the exit hook.
struct data_args_t
{
    int32_t fd;
    // const char *buf;     // we cannot use pointers like this with bpf2go... see https://github.com/cilium/ebpf/issues/1064
    uintptr_t buf;
};

// An helper struct that hold the input arguments of the close syscall.
struct close_args_t
{
    int32_t fd;
};

// A struct describing the event that we send to the user mode upon a new connection.
struct socket_open_event_t
{
    // The time of the event.
    uint64_t timestamp_ns;
    // A unique ID for the connection.
    struct conn_id_t conn_id;
    // The address of the client.
    struct sockaddr_in addr;
};

// Struct describing the close event being sent to the user mode.
struct socket_close_event_t
{
    // Timestamp of the close syscall
    uint64_t timestamp_ns;
    // The unique ID of the connection
    struct conn_id_t conn_id;
    // Total number of bytes written on that connection
    int64_t wr_bytes;
    // Total number of bytes read on that connection
    int64_t rd_bytes;
};

struct socket_traffic_event_t
{
    // We split attributes into a separate struct, because BPF gets upset if you do lots of
    // size arithmetic. This makes it so that it's attributes followed by message.
    struct attr_t
    {
        // The timestamp when syscall completed (return probe was triggered).
        uint64_t timestamp_ns;

        // Connection identifier (PID, FD, etc.).
        struct conn_id_t conn_id;

        // The type of the actual data that the msg field encodes, which is used by the caller
        // to determine how to interpret the data.
        enum traffic_direction_t direction;

        // The size of the original message. We use this to truncate msg field to minimize the amount
        // of data being transferred.
        uint32_t msg_size;

        // A 0-based position number for this event on the connection, in terms of byte position.
        // The position is for the first byte of this message.
        uint64_t pos;
    } attr;
    char msg[MAX_MSG_SIZE];
};
