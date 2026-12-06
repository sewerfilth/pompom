#ifndef POMPOM_COMPAT_H
#define POMPOM_COMPAT_H

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #ifdef _MSC_VER
  #pragma comment(lib, "ws2_32.lib")
  #endif

  typedef SOCKET pp_socket_t;
  #define PP_INVALID_SOCKET INVALID_SOCKET
  #define pp_close_socket closesocket
  #define pp_poll WSAPoll
  #define pp_errno WSAGetLastError()

  /* MSVC has no ssize_t; mingw-w64's own CRT (corecrt.h) already defines
   * one, so defining it again here would conflict. */
  #if !defined(__MINGW32__)
  #include <basetsd.h>
  typedef SSIZE_T ssize_t;
  #endif

  static inline void pp_net_init(void) {
      static int inited = 0;
      if (!inited) { WSADATA w; WSAStartup(MAKEWORD(2,2), &w); inited = 1; }
  }
  static inline void pp_net_cleanup(void) { WSACleanup(); }
  static inline void pp_no_inherit(pp_socket_t fd) {
      SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
  }
  /* WSAPoll can report a socket ready with only an error pending (a send to a
   * port nobody holds), and a blocking recv then waits for ever. So receives
   * must not block, and a failed one yields instead of spinning. */
  static inline void pp_never_block(pp_socket_t fd) {
      u_long on = 1;
      ioctlsocket(fd, FIONBIO, &on);
  }
  static inline void pp_recv_failed(void) { Sleep(1); }

#elif defined(__SWITCH__)
  /* Nintendo Switch: libnx provides BSD sockets via bsd:u service.
   * Must call socketInitializeDefault() before any socket operations. */
  #include <switch.h>
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <poll.h>
  #include <fcntl.h>
  #include <errno.h>

  typedef int pp_socket_t;
  #define PP_INVALID_SOCKET (-1)
  #define pp_close_socket close
  #define pp_poll poll
  #define pp_errno errno

  static inline void pp_net_init(void) {
      static int inited = 0;
      if (!inited) { socketInitializeDefault(); inited = 1; }
  }
  static inline void pp_net_cleanup(void) { socketExit(); }
  static inline void pp_no_inherit(pp_socket_t fd) { (void)fd; }
  static inline void pp_never_block(pp_socket_t fd) { (void)fd; }
  static inline void pp_recv_failed(void) {}

#else
  /* POSIX (Linux, macOS, etc.) */
  #include <sys/socket.h>
  #include <sys/types.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <poll.h>
  #include <fcntl.h>
  #include <errno.h>

  typedef int pp_socket_t;
  #define PP_INVALID_SOCKET (-1)
  #define pp_close_socket close
  #define pp_poll poll
  #define pp_errno errno

  static inline void pp_net_init(void) {}
  static inline void pp_net_cleanup(void) {}
  static inline void pp_never_block(pp_socket_t fd) { (void)fd; }
  static inline void pp_recv_failed(void) {}
  /* Close the socket in programs this process launches. */
  static inline void pp_no_inherit(pp_socket_t fd) {
  #ifdef FD_CLOEXEC
      fcntl(fd, F_SETFD, FD_CLOEXEC);
  #else
      (void)fd;
  #endif
  }
#endif

/* Ask for room to receive a burst (best effort: the system may grant less).
 * Datagram mode loses a whole message with any one fragment, and some default
 * buffers are smaller than one burst. */
#define PP_RCVBUF_BYTES (4 << 20)

static inline void pp_grow_rcvbuf(pp_socket_t fd) {
    int bytes = PP_RCVBUF_BYTES;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&bytes, sizeof(bytes));
}

#endif /* POMPOM_COMPAT_H */
