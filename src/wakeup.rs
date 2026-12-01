#[cfg(unix)]
mod imp {
    use std::os::unix::io::RawFd;
    use std::sync::OnceLock;

    struct WakeupPipe {
        read_fd: RawFd,
        write_fd: RawFd,
    }

    static PIPE: OnceLock<Option<WakeupPipe>> = OnceLock::new();

    fn set_cloexec_and_nonblock(fd: RawFd) -> bool {
        unsafe {
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags < 0 || libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
                return false;
            }
            let status_flags = libc::fcntl(fd, libc::F_GETFL);
            if status_flags < 0
                || libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) < 0
            {
                return false;
            }
        }
        true
    }

    fn init_pipe() -> Option<WakeupPipe> {
        let mut fds = [-1 as libc::c_int; 2];

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };

        if rc != 0 {
            return None;
        }

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            if !set_cloexec_and_nonblock(fds[0]) || !set_cloexec_and_nonblock(fds[1]) {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                return None;
            }
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = set_cloexec_and_nonblock;

        Some(WakeupPipe {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    fn pipe() -> Option<&'static WakeupPipe> {
        PIPE.get_or_init(init_pipe).as_ref()
    }

    pub fn wakeup_fd() -> Option<i64> {
        pipe().map(|p| i64::from(p.read_fd))
    }

    pub fn notify() {
        let Some(p) = pipe() else {
            return;
        };
        let byte: u8 = 1;
        loop {
            let n = unsafe {
                libc::write(
                    p.write_fd,
                    (&byte as *const u8).cast::<libc::c_void>(),
                    1,
                )
            };
            if n >= 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // EAGAIN/EWOULDBLOCK means the pipe buffer already has unread wakeup bytes.
                _ => break,
            }
        }
    }

    pub fn drain() -> usize {
        let Some(p) = pipe() else {
            return 0;
        };
        let mut buf = [0u8; 256];
        let mut total = 0usize;
        loop {
            let n = unsafe {
                libc::read(
                    p.read_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n > 0 {
                total += n as usize;
                if (n as usize) < buf.len() {
                    break;
                }
            } else if n == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        total
    }
}

#[cfg(not(unix))]
mod imp {
    pub fn wakeup_fd() -> Option<i64> {
        None
    }

    pub fn notify() {}

    pub fn drain() -> usize {
        0
    }
}

pub use imp::{drain, notify, wakeup_fd};
