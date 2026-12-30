//! 系统内存压力。保温池平时按设置的上限全部保留，切换账号无需重载；
//! 只有系统报告内存紧张时才收紧上限，回收最久未用的后台账号网页。

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryPressure {
  Normal,
  Warning,
  Critical,
}

impl MemoryPressure {
  fn as_u8(self) -> u8 {
    match self {
      Self::Normal => 0,
      Self::Warning => 1,
      Self::Critical => 2,
    }
  }

  fn from_u8(v: u8) -> Self {
    match v {
      1 => Self::Warning,
      2 => Self::Critical,
      _ => Self::Normal,
    }
  }

  pub(crate) fn label(self) -> &'static str {
    match self {
      Self::Normal => "normal",
      Self::Warning => "warning",
      Self::Critical => "critical",
    }
  }

  fn parse_override(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "normal" => Some(Self::Normal),
      "warn" | "warning" => Some(Self::Warning),
      "critical" => Some(Self::Critical),
      _ => None,
    }
  }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// 最近一次轮询得到的压力等级。
pub(crate) fn current() -> MemoryPressure {
  MemoryPressure::from_u8(CURRENT.load(Ordering::Acquire))
}

/// 记录新等级，返回它是否与上一次不同。
pub(crate) fn update(next: MemoryPressure) -> bool {
  CURRENT.swap(next.as_u8(), Ordering::AcqRel) != next.as_u8()
}

/// macOS `kern.memorystatus_vm_pressure_level`：1 正常，2 警告，4 紧急；其余值按正常处理。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn from_kernel_level(level: i32) -> MemoryPressure {
  match level {
    2 => MemoryPressure::Warning,
    4 => MemoryPressure::Critical,
    _ => MemoryPressure::Normal,
  }
}

/// Windows 物理内存占用百分比（`GlobalMemoryStatusEx.dwMemoryLoad`）：≥95 紧急，≥90 警告。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn from_memory_load_percent(load: u32) -> MemoryPressure {
  match load {
    95.. => MemoryPressure::Critical,
    90..=94 => MemoryPressure::Warning,
    _ => MemoryPressure::Normal,
  }
}

/// Linux `/proc/meminfo`：可用内存不足总量的 5% 为紧急，不足 10% 为警告。缺字段时按正常处理。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn from_proc_meminfo(meminfo: &str) -> MemoryPressure {
  let field_kb = |name: &str| -> Option<u64> {
    meminfo.lines().find_map(|line| {
      let rest = line.strip_prefix(name)?.strip_prefix(':')?;
      rest.split_whitespace().next()?.parse().ok()
    })
  };
  let (Some(total), Some(available)) = (field_kb("MemTotal"), field_kb("MemAvailable")) else {
    return MemoryPressure::Normal;
  };
  if total == 0 {
    return MemoryPressure::Normal;
  }
  match available * 100 / total {
    0..=4 => MemoryPressure::Critical,
    5..=9 => MemoryPressure::Warning,
    _ => MemoryPressure::Normal,
  }
}

/// 读取系统当前的内存压力。环境变量 `AGENTME_MEMORY_PRESSURE` 可设为 normal / warning / critical，
/// 用于在不制造真实内存压力的情况下验收回收行为。
pub(crate) fn read_system() -> MemoryPressure {
  if let Some(forced) = std::env::var("AGENTME_MEMORY_PRESSURE")
    .ok()
    .as_deref()
    .and_then(MemoryPressure::parse_override)
  {
    return forced;
  }
  read_platform().unwrap_or(MemoryPressure::Normal)
}

#[cfg(target_os = "macos")]
fn read_platform() -> Option<MemoryPressure> {
  read_kernel_level().map(from_kernel_level)
}

#[cfg(windows)]
fn read_platform() -> Option<MemoryPressure> {
  #[repr(C)]
  struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
  }

  #[link(name = "kernel32")]
  unsafe extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
  }

  let mut status = MemoryStatusEx {
    dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
    dw_memory_load: 0,
    ull_total_phys: 0,
    ull_avail_phys: 0,
    ull_total_page_file: 0,
    ull_avail_page_file: 0,
    ull_total_virtual: 0,
    ull_avail_virtual: 0,
    ull_avail_extended_virtual: 0,
  };
  let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
  (ok != 0).then(|| from_memory_load_percent(status.dw_memory_load))
}

#[cfg(target_os = "linux")]
fn read_platform() -> Option<MemoryPressure> {
  std::fs::read_to_string("/proc/meminfo")
    .ok()
    .map(|s| from_proc_meminfo(&s))
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn read_platform() -> Option<MemoryPressure> {
  None
}

#[cfg(target_os = "macos")]
fn read_kernel_level() -> Option<i32> {
  use std::ffi::{c_char, c_int, c_void};

  unsafe extern "C" {
    fn sysctlbyname(
      name: *const c_char,
      oldp: *mut c_void,
      oldlenp: *mut usize,
      newp: *mut c_void,
      newlen: usize,
    ) -> c_int;
  }

  let mut level: c_int = 0;
  let mut len = std::mem::size_of::<c_int>();
  let rc = unsafe {
    sysctlbyname(
      c"kern.memorystatus_vm_pressure_level".as_ptr(),
      (&raw mut level).cast::<c_void>(),
      &mut len,
      std::ptr::null_mut(),
      0,
    )
  };
  (rc == 0 && len == std::mem::size_of::<c_int>()).then_some(level)
}

/// 保温池在当前压力下的运行上限：警告时只留当前账号和最近用过的 2 个，紧急时只留当前账号。
/// 正在群聊中工作、需要登录和「保持就绪」的账号不会被回收，实际数量可能高于这个上限。
pub(crate) fn warm_pool_cap(configured: usize, pressure: MemoryPressure) -> usize {
  match pressure {
    MemoryPressure::Normal => configured,
    MemoryPressure::Warning => configured.min(3),
    MemoryPressure::Critical => configured.min(1),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn kernel_levels_map_to_pressure() {
    assert_eq!(from_kernel_level(1), MemoryPressure::Normal);
    assert_eq!(from_kernel_level(2), MemoryPressure::Warning);
    assert_eq!(from_kernel_level(4), MemoryPressure::Critical);
    assert_eq!(from_kernel_level(0), MemoryPressure::Normal);
    assert_eq!(from_kernel_level(-1), MemoryPressure::Normal);
  }

  #[test]
  fn normal_pressure_keeps_configured_cap() {
    assert_eq!(warm_pool_cap(8, MemoryPressure::Normal), 8);
    assert_eq!(warm_pool_cap(24, MemoryPressure::Normal), 24);
  }

  #[test]
  fn warning_keeps_current_plus_two_recent() {
    assert_eq!(warm_pool_cap(8, MemoryPressure::Warning), 3);
    assert_eq!(warm_pool_cap(2, MemoryPressure::Warning), 2);
  }

  #[test]
  fn critical_keeps_only_current() {
    assert_eq!(warm_pool_cap(8, MemoryPressure::Critical), 1);
    assert_eq!(warm_pool_cap(1, MemoryPressure::Critical), 1);
  }

  #[test]
  fn override_values_parse() {
    assert_eq!(MemoryPressure::parse_override("warn"), Some(MemoryPressure::Warning));
    assert_eq!(MemoryPressure::parse_override(" Critical "), Some(MemoryPressure::Critical));
    assert_eq!(MemoryPressure::parse_override("normal"), Some(MemoryPressure::Normal));
    assert_eq!(MemoryPressure::parse_override("high"), None);
  }

  #[test]
  fn update_reports_changes_only() {
    update(MemoryPressure::Normal);
    assert!(!update(MemoryPressure::Normal));
    assert!(update(MemoryPressure::Warning));
    assert_eq!(current(), MemoryPressure::Warning);
    assert!(update(MemoryPressure::Normal));
  }

  #[test]
  fn windows_memory_load_thresholds() {
    assert_eq!(from_memory_load_percent(50), MemoryPressure::Normal);
    assert_eq!(from_memory_load_percent(89), MemoryPressure::Normal);
    assert_eq!(from_memory_load_percent(90), MemoryPressure::Warning);
    assert_eq!(from_memory_load_percent(94), MemoryPressure::Warning);
    assert_eq!(from_memory_load_percent(95), MemoryPressure::Critical);
    assert_eq!(from_memory_load_percent(100), MemoryPressure::Critical);
  }

  #[test]
  fn linux_meminfo_thresholds() {
    let info = |avail: u64| format!("MemTotal:       16000000 kB\nMemFree:          100000 kB\nMemAvailable:   {avail} kB\n");
    assert_eq!(from_proc_meminfo(&info(8_000_000)), MemoryPressure::Normal);
    assert_eq!(from_proc_meminfo(&info(1_600_000)), MemoryPressure::Normal);
    assert_eq!(from_proc_meminfo(&info(1_500_000)), MemoryPressure::Warning);
    assert_eq!(from_proc_meminfo(&info(700_000)), MemoryPressure::Critical);
    assert_eq!(from_proc_meminfo("MemTotal: 100 kB\n"), MemoryPressure::Normal);
    assert_eq!(from_proc_meminfo(""), MemoryPressure::Normal);
  }

  #[cfg(target_os = "macos")]
  #[test]
  fn kernel_level_is_readable_on_macos() {
    let level = read_kernel_level().expect("sysctl kern.memorystatus_vm_pressure_level");
    assert!(matches!(level, 1 | 2 | 4), "unexpected level {level}");
  }
}
