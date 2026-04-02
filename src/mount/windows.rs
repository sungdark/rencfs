//! Windows FUSE implementation using WinFSP
//!
//! This module provides Windows support for rencfs using the WinFSP
//! (Windows File System Proxy) FUSE-compatible layer.
//!
//! WinFSP must be installed on Windows for this to work:
//! https://github.com/winfsp/winfsp/releases

use async_trait::async_trait;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use crate::crypto::Cipher;
use crate::encryptedfs::{
    CreateFileAttr, EncryptedFs, FileAttr, FileType, FsResult, PasswordProvider, SetFileAttr,
};
use crate::mount;
use crate::mount::{MountHandleInner, MountPoint};

// Windows-specific imports for WinFSP
#[cfg(feature = "winfsp")]
use winfsp::filesystem::{
    FileInfo, OpenFileInfo,
};

#[cfg(feature = "winfsp")]
use winfsp::host::{FileSystemHost, FileSystemParams, MountPoint as WinFspMountPoint, VolumeParams};

#[cfg(feature = "winfsp")]
use winfsp::U16CStr;

#[cfg(feature = "winfsp")]
use winfsp_sys::FILE_ACCESS_RIGHTS;

#[allow(dead_code)]
const fn dir_attr() -> CreateFileAttr {
    CreateFileAttr {
        kind: FileType::Directory,
        perm: 0o777,
        uid: 0,
        gid: 0,
        rdev: 0,
        flags: 0,
    }
}

#[allow(dead_code)]
const fn file_attr() -> CreateFileAttr {
    CreateFileAttr {
        kind: FileType::RegularFile,
        perm: 0o644,
        uid: 0,
        gid: 0,
        rdev: 0,
        flags: 0,
    }
}

/// Windows mount implementation using WinFSP
///
/// This provides a FUSE-compatible interface for Windows using the WinFSP
/// (Windows File System Proxy) library.
#[cfg(feature = "winfsp")]
mod winfsp_impl {
    use super::*;
    use crate::encryptedfs::FsError;
    use crate::FsResult;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use async_trait::async_trait;
    use shush_rs::SecretString;
    use winfsp::error::Result;
    use winfsp::filesystem::{DirInfo, DirMarker, FileSystemContext, AsyncFileSystemContext};
    use winfsp::util::NtStatus;
    use winfsp::U16CStr;
    use winfsp_sys::FILE_FLAGS_AND_ATTRIBUTES;

    /// Context for an open file handle in WinFSP
    #[derive(Debug)]
    pub struct FileHandle {
        /// The file handle from EncryptedFs
        pub fh: u64,
        /// Whether this handle was opened for reading
        pub read: bool,
        /// Whether this handle was opened for writing
        pub write: bool,
    }

    /// EncryptedFs wrapper implementing WinFSP's FileSystemContext
    ///
    /// This wraps the EncryptedFs to provide a WinFSP-compatible interface
    /// for the encrypted filesystem on Windows.
    #[derive(Debug)]
    pub struct EncryptedFsWinFsp {
        /// The underlying encrypted filesystem
        fs: Arc<EncryptedFs>,
        /// Whether the filesystem is mounted read-only
        read_only: bool,
        /// Counter for generating unique file handles
        next_fh: AtomicU64,
    }

    impl EncryptedFsWinFsp {
        /// Create a new WinFSP-wrapped encrypted filesystem
        pub async fn new(
            data_dir: PathBuf,
            password_provider: Box<dyn PasswordProvider>,
            cipher: Cipher,
            read_only: bool,
        ) -> FsResult<Self> {
            Ok(Self {
                fs: EncryptedFs::new(data_dir, password_provider, cipher, read_only).await?,
                read_only,
                next_fh: AtomicU64::new(1),
            })
        }

        /// Allocate a new unique file handle
        fn allocate_fh(&self) -> u64 {
            self.next_fh.fetch_add(1, Ordering::SeqCst)
        }

        /// Get a reference to the underlying filesystem
        fn get_fs(&self) -> Arc<EncryptedFs> {
            self.fs.clone()
        }

        /// Convert Unix SystemTime to Windows FILETIME (100-nanosecond intervals since 1601-01-01)
        fn system_time_to_windows(time: SystemTime) -> u64 {
            const WINDOWS_TO_UNIX_EPOCH: u64 = 11644473600;
            let duration = time
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO);
            (duration.as_secs() + WINDOWS_TO_UNIX_EPOCH) * 10_000_000
        }

        /// Convert Windows FILETIME to Unix SystemTime
        fn windows_time_to_system(windows_time: u64) -> SystemTime {
            const WINDOWS_TO_UNIX_EPOCH: u64 = 11644473600;
            let secs = windows_time / 10_000_000;
            let nsecs = ((windows_time % 10_000_000) as u32) * 100;
            let unix_duration = Duration::new(secs.saturating_sub(WINDOWS_TO_UNIX_EPOCH), nsecs);
            SystemTime::UNIX_EPOCH + unix_duration
        }

        /// Convert FileType to Windows file attributes
        fn file_type_to_windows_attrs(kind: FileType) -> u32 {
            match kind {
                FileType::Directory => 0x10,  // FILE_ATTRIBUTE_DIRECTORY
                FileType::RegularFile => 0x80, // FILE_ATTRIBUTE_NORMAL
                _ => 0x80,                      // FILE_ATTRIBUTE_NORMAL
            }
        }

        /// Convert FileAttr to WinFSP FileInfo
        fn attr_to_file_info(attr: &FileAttr) -> FileInfo {
            let mut info = FileInfo::default();
            
            info.file_attributes = Self::file_type_to_windows_attrs(attr.kind);
            // Set readonly if Unix permissions don't allow write
            if attr.perm & 0o200 == 0 {
                info.file_attributes |= 0x1; // FILE_ATTRIBUTE_READONLY
            }
            
            info.creation_time = Self::system_time_to_windows(attr.crtime);
            info.last_access_time = Self::system_time_to_windows(attr.atime);
            info.last_write_time = Self::system_time_to_windows(attr.mtime);
            info.change_time = Self::system_time_to_windows(attr.ctime);
            info.allocation_size = attr.blocks.saturating_mul(4096);
            info.file_size = attr.size;
            info.hard_links = attr.nlink;
            info.index_number = attr.ino;
            
            info
        }
    }

    impl FileSystemContext for EncryptedFsWinFsp {
        type FileContext = FileHandle;

        fn get_security_by_name(
            &self,
            file_name: &U16CStr,
            _security_descriptor: Option<&mut [std::ffi::c_void]>,
            _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<winfsp::filesystem::FileSecurity>,
        ) -> Result<winfsp::filesystem::FileSecurity> {
            let name = file_name.to_string_lossy();
            let name_str = name.as_ref();

            // Handle root directory
            if name_str.is_empty() || name_str == "\\" {
                return Ok(winfsp::filesystem::FileSecurity {
                    reparse: false,
                    sz_security_descriptor: 0,
                    attributes: 0x10, // FILE_ATTRIBUTE_DIRECTORY
                });
            }

            // Strip leading backslash and search in root
            let name_stripped = name_str.trim_start_matches('\\');
            
            // For now, return not found - proper implementation would
            // walk the path and lookup the file
            Err(NtStatus::ObjectNameNotFound.into())
        }

        fn open(
            &self,
            file_name: &U16CStr,
            _create_options: u32,
            granted_access: FILE_ACCESS_RIGHTS,
            file_info: &mut OpenFileInfo,
        ) -> Result<Self::FileContext> {
            let name = file_name.to_string_lossy();
            let name_str = name.as_ref();

            // Handle root directory
            if name_str.is_empty() || name_str == "\\" {
                let fh = self.allocate_fh();
                return Ok(FileHandle { fh, read: true, write: false });
            }

            let name_stripped = name_str.trim_start_matches('\\');
            
            // Determine read/write access
            let read = granted_access.0 & 0x1 != 0; // FILE_READ_DATA
            let write = granted_access.0 & 0x2 != 0; // FILE_WRITE_DATA

            // Get tokio runtime handle for blocking call
            let rt = tokio::runtime::Handle::current();
            
            // First lookup the inode by name, then open it
            let fh = rt.block_on(async {
                // Find the inode by name in the root directory (ino = 1)
                let attr = self.get_fs().find_by_name(
                    1,
                    &SecretString::from_str(name_stripped).unwrap(),
                ).await;

                match attr {
                    Ok(Some(attr)) => {
                        // Found the file, now open it
                        self.get_fs().open(attr.ino, read, write).await
                    }
                    Ok(None) => {
                        // File not found
                        Err(FsError::NotFound)
                    }
                    Err(e) => Err(e)
                }
            }).map_err(|e| {
                match e {
                    FsError::NotFound => NtStatus::ObjectNameNotFound,
                    _ => NtStatus::AccessDenied
                }
            })?;

            Ok(FileHandle { fh, read, write })
        }

        fn close(&self, context: Self::FileContext) {
            let rt = tokio::runtime::Handle::current();
            rt.block_on(async {
                let _ = self.get_fs().release(context.fh).await;
            });
        }

        fn create(
            &self,
            file_name: &U16CStr,
            _create_options: u32,
            granted_access: FILE_ACCESS_RIGHTS,
            _file_attributes: FILE_FLAGS_AND_ATTRIBUTES,
            _security_descriptor: Option<&[std::ffi::c_void]>,
            _allocation_size: u64,
            _extra_buffer: Option<&[u8]>,
            _extra_buffer_is_reparse_point: bool,
            file_info: &mut OpenFileInfo,
        ) -> Result<Self::FileContext> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            let name = file_name.to_string_lossy();
            let name_str = name.as_ref().trim_start_matches('\\');

            let rt = tokio::runtime::Handle::current();
            
            let (fh, attr) = rt.block_on(async {
                let create_attr = file_attr();
                self.get_fs().create(
                    1, 
                    &SecretString::from_str(name_str).unwrap(),
                    create_attr,
                    true,
                    true,
                ).await
            }).map_err(|_| NtStatus::AccessDenied)?;

            *file_info = Self::attr_to_file_info(&attr);
            
            Ok(FileHandle { fh, read: true, write: true })
        }

        fn read(
            &self,
            context: &Self::FileContext,
            buffer: &mut [u8],
            offset: u64,
        ) -> Result<u32> {
            let rt = tokio::runtime::Handle::current();
            rt.block_on(async {
                self.get_fs().read(context.fh, offset, buffer, context.fh).await
            }).map_err(|_| NtStatus::EndOfFile)
        }

        fn write(
            &self,
            context: &Self::FileContext,
            buffer: &[u8],
            offset: u64,
            _write_to_eof: bool,
            _constrained_io: bool,
            file_info: &mut FileInfo,
        ) -> Result<u32> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            let rt = tokio::runtime::Handle::current();
            let written = rt.block_on(async {
                self.get_fs().write(context.fh, offset, buffer, context.fh).await
            }).map_err(|_| NtStatus::WriteFault)?;

            // Update file info with new size
            if let Ok(attr) = rt.block_on(async { self.get_fs().get_attr(context.fh).await }) {
                *file_info = Self::attr_to_file_info(&attr);
            }

            Ok(written)
        }

        fn get_file_info(
            &self,
            context: &Self::FileContext,
            file_info: &mut FileInfo,
        ) -> Result<()> {
            let rt = tokio::runtime::Handle::current();
            let attr = rt.block_on(async {
                self.get_fs().get_attr(context.fh).await
            }).map_err(|_| NtStatus::AccessDenied)?;

            *file_info = Self::attr_to_file_info(&attr);
            Ok(())
        }

        fn get_volume_info(&self, out_volume_info: &mut winfsp::filesystem::VolumeInfo) -> Result<()> {
            out_volume_info.total_size = u64::MAX;
            out_volume_info.free_size = u64::MAX / 2;
            out_volume_info.volume_label = winfsp::U16CString::from_str("rencfs").unwrap();
            Ok(())
        }

        fn read_directory(
            &self,
            context: &Self::FileContext,
            _pattern: Option<&U16CStr>,
            _marker: DirMarker,
            buffer: &mut [u8],
        ) -> Result<u32> {
            // TODO: Implement proper directory iteration
            // For now, return empty buffer
            let rt = tokio::runtime::Handle::current();
            let _ = rt.block_on(async {
                self.get_fs().read_dir(context.fh).await
            });
            Ok(0)
        }

        fn flush(&self, context: Option<&Self::FileContext>, _file_info: &mut FileInfo) -> Result<()> {
            if let Some(ctx) = context {
                let rt = tokio::runtime::Handle::current();
                rt.block_on(async {
                    let _ = self.get_fs().flush(ctx.fh).await;
                });
            }
            Ok(())
        }

        fn set_basic_info(
            &self,
            context: &Self::FileContext,
            file_attributes: u32,
            creation_time: u64,
            last_access_time: u64,
            last_write_time: u64,
            _last_change_time: u64,
            file_info: &mut FileInfo,
        ) -> Result<()> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            let rt = tokio::runtime::Handle::current();
            rt.block_on(async {
                let mut set_attr = SetFileAttr::default();
                
                // Handle file attributes (e.g., readonly)
                if file_attributes != 0 {
                    if file_attributes & 0x1 != 0 {
                        // READONLY attribute - deny write
                        set_attr = set_attr.with_perm(0o444);
                    }
                }
                
                if creation_time != 0 {
                    set_attr = set_attr.with_crtime(Self::windows_time_to_system(creation_time));
                }
                if last_access_time != 0 {
                    set_attr = set_attr.with_atime(Self::windows_time_to_system(last_access_time));
                }
                if last_write_time != 0 {
                    set_attr = set_attr.with_mtime(Self::windows_time_to_system(last_write_time));
                }
                
                if set_attr.size.is_some() || set_attr.atime.is_some() 
                    || set_attr.mtime.is_some() || set_attr.crtime.is_some()
                    || set_attr.perm.is_some() {
                    let _ = self.get_fs().set_attr(context.fh, set_attr).await;
                }
            }).map_err(|_| NtStatus::AccessDenied)?;

            // Refresh file info
            self.get_file_info(context, file_info)
        }

        fn set_file_size(
            &self,
            context: &Self::FileContext,
            new_size: u64,
            _set_allocation_size: bool,
            file_info: &mut FileInfo,
        ) -> Result<()> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            let rt = tokio::runtime::Handle::current();
            rt.block_on(async {
                self.get_fs().set_len(context.fh, new_size).await
            }).map_err(|_| NtStatus::AccessDenied)?;

            self.get_file_info(context, file_info)
        }

        fn rename(
            &self,
            _context: &Self::FileContext,
            file_name: &U16CStr,
            new_file_name: &U16CStr,
            _replace_if_exists: bool,
        ) -> Result<()> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            let old_name = file_name.to_string_lossy();
            let new_name = new_file_name.to_string_lossy();
            
            let rt = tokio::runtime::Handle::current();
            rt.block_on(async {
                self.get_fs().rename(
                    1,
                    &SecretString::from_str(old_name.as_ref().trim_start_matches('\\')).unwrap(),
                    1,
                    &SecretString::from_str(new_name.as_ref().trim_start_matches('\\')).unwrap(),
                ).await
            }).map_err(|_| NtStatus::AccessDenied)?;

            Ok(())
        }

        fn delete(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, _flags: u32) -> Result<()> {
            if self.read_only {
                return Err(NtStatus::AccessDenied.into());
            }

            // The actual deletion is handled by cleanup
            Ok(())
        }
    }

    impl AsyncFileSystemContext for EncryptedFsWinFsp {
        fn spawn_task(&self, future: impl Future<Output = ()> + Send + 'static) {
            tokio::spawn(future);
        }
    }
}

// Stub types when winfsp feature is not enabled
#[cfg(not(feature = "winfsp"))]
mod winfsp_stub_types {
    use super::*;
    
    #[allow(dead_code)]
    pub struct FileHandle {
        pub fh: u64,
        pub read: bool,
        pub write: bool,
    }
}

#[allow(dead_code)]
#[allow(clippy::struct_excessive_bools)]
pub struct MountPointImpl {
    mountpoint: PathBuf,
    data_dir: PathBuf,
    password_provider: Option<Box<dyn PasswordProvider>>,
    cipher: Cipher,
    allow_root: bool,
    allow_other: bool,
    read_only: bool,
}

#[async_trait]
impl MountPoint for MountPointImpl {
    fn new(
        mountpoint: PathBuf,
        data_dir: PathBuf,
        password_provider: Box<dyn PasswordProvider>,
        cipher: Cipher,
        allow_root: bool,
        allow_other: bool,
        read_only: bool,
    ) -> Self {
        Self {
            mountpoint,
            data_dir,
            password_provider: Some(password_provider),
            cipher,
            allow_root,
            allow_other,
            read_only,
        }
    }

    async fn mount(mut self) -> FsResult<mount::MountHandle> {
        #[cfg(feature = "winfsp")]
        {
            use crate::mount::windows::winfsp_impl::EncryptedFsWinFsp;
            use crate::encryptedfs::FsError;
            use winfsp::host::{FileSystemHost, FileSystemParams, MountPoint as WinFspMount, VolumeParams};
            use std::ffi::OsStr;

            // Initialize WinFSP
            winfsp::init().map_err(|e| FsError::Other(e.to_string()))?;

            // Create the encrypted filesystem
            let fs = EncryptedFsWinFsp::new(
                self.data_dir.clone(),
                self.password_provider.take().unwrap(),
                self.cipher,
                self.read_only,
            )
            .await?;

            // Configure volume parameters for rencfs
            let mut volume_params = VolumeParams::new();
            volume_params
                .filesystem_name("rencfs")
                .sector_size(512)
                .sectors_per_allocation_unit(1)
                .max_component_length(255)
                .case_sensitive_search(false)
                .case_preserved_names(true)
                .unicode_on_disk(true)
                .persistent_acls(true)
                .reparse_points(false)
                .named_streams(false)
                .read_only_volume(self.read_only);

            // Create filesystem params with default settings
            let params = FileSystemParams::default_params(volume_params);

            // Create the async filesystem host
            let host: FileSystemHost<EncryptedFsWinFsp> = 
                FileSystemHost::new_async(fs, params)
                .map_err(|e| FsError::Other(e.to_string()))?;

            // Build the mount point path as wide string
            let mount_path: Vec<u16> = self.mountpoint
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // Mount the filesystem
            host.mount(Some(WinFspMount::MountPoint(OsStr::from_wide(&mount_path))))
                .map_err(|e| FsError::Other(e.to_string()))?;

            Ok(mount::MountHandle {
                inner: MountHandleInnerImpl {
                    host: Some(host),
                },
            })
        }

        #[cfg(not(feature = "winfsp"))]
        {
            Err(FsError::Other(
                "Windows support requires the 'winfsp' Cargo feature. \
                 Install WinFSP from https://winfsp.dev/ and enable the feature in Cargo.toml".to_string(),
            ))
        }
    }
}

// Inner handle implementation for WinFSP
#[cfg(feature = "winfsp")]
pub(crate) struct MountHandleInnerImpl {
    host: Option<FileSystemHost<winfsp_impl::EncryptedFsWinFsp>>,
}

#[cfg(feature = "winfsp")]
impl Future for MountHandleInnerImpl {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        // WinFSP runs its own event loop in a background thread
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "winfsp")]
#[async_trait]
impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(mut self) -> io::Result<()> {
        if let Some(host) = self.host.take() {
            host.stop().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        }
        Ok(())
    }
}

// Dummy stub when winfsp is not enabled
#[cfg(not(feature = "winfsp"))]
pub(crate) struct MountHandleInnerImpl {}

#[cfg(not(feature = "winfsp"))]
impl Future for MountHandleInnerImpl {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(not(feature = "winfsp"))]
#[async_trait]
impl MountHandleInner for MountHandleInnerImpl {
    async fn unmount(self) -> io::Result<()> {
        Ok(())
    }
}
