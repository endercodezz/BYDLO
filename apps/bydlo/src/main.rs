//! BYDLO desktop application. Desktop and CLI entry points.
//! Keep console diagnostics bilingual. Recovery can run before preferences are
//! loaded, and startup errors may prevent Slint from initializing translations.

mod components;
mod desktop;
mod tray;

use bydlo_runtime::{
    desktop::Claim,
    recovery::{self, Error, Resource},
    safety::SafetyPolicy,
};
use std::process::ExitCode;

fn main() -> std::process::ExitCode {
    let policy = SafetyPolicy::from_process();
    let mut args = std::env::args_os().skip(1);
    let action = args.next();
    if action.as_deref() == Some("--proxy-guardian".as_ref()) {
        return bydlo_runtime::engines::run_guardian(args.collect());
    }
    if action.as_deref() == Some("component".as_ref()) {
        return components::run(args.collect());
    }
    if action.as_deref() == Some("settings".as_ref())
        && args.next().is_some_and(|a| a == "restore-network")
    {
        return recover(policy, true);
    }
    // Check before automatic recovery, user storage and display initialization.
    start_desktop(bydlo_runtime::desktop::is_linux_root(), || {
        let instance = match bydlo_runtime::desktop::claim() {
            Ok(Claim::First(instance)) => Some(instance),
            Ok(Claim::Shown) => return ExitCode::SUCCESS,
            Ok(Claim::Silent) => {
                let message = "BYDLO уже запущен / BYDLO is already running";
                eprintln!("{message}");
                bydlo_runtime::desktop::notify_running(policy, message);
                return ExitCode::FAILURE;
            }
            // A file system without locks must not keep the application from starting.
            Err(_) => None,
        };
        if action.is_none() {
            recover(policy, false);
        }
        match desktop::run(policy, instance) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("Не удалось открыть интерфейс / Cannot open desktop UI");
                ExitCode::FAILURE
            }
        }
    })
}

fn start_desktop(is_linux_root: bool, start: impl FnOnce() -> ExitCode) -> ExitCode {
    if is_linux_root {
        eprintln!(
            "Запустите BYDLO от обычного пользователя без sudo. Для операций с правами root используйте bydlo-helper.\n\
             Run BYDLO as a regular user without sudo. Use bydlo-helper for privileged operations."
        );
        return ExitCode::FAILURE;
    }
    start()
}

fn recover(policy: SafetyPolicy, manual: bool) -> ExitCode {
    let report = match recovery::restore_network(policy) {
        Ok(report) => report,
        Err(Error::Active) => {
            if manual {
                eprintln!("Сеанс активен, настройки сохранены / Active session left untouched");
            }
            return ExitCode::SUCCESS;
        }
        Err(Error::Unavailable) if !manual => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{}",
                match error {
                    Error::Invalid =>
                        "Журнал повреждён или несовместим / Invalid or incompatible journal",
                    Error::Unavailable => "Восстановление отключено / Recovery disabled",
                    _ =>
                        "Не удалось восстановить сеть. Повторите попытку / Network recovery failed. Try again",
                }
            );
            return ExitCode::FAILURE;
        }
    };
    if manual && report.helper_damaged {
        eprintln!(
            "Журнал службы BYDLO повреждён. Откройте «Настройки → Восстановить сеть». / The BYDLO Helper journal is damaged. Open Settings → Restore network."
        );
        return ExitCode::FAILURE;
    }
    if manual && report.helper_busy {
        eprintln!(
            "Служба BYDLO занята. Повторите восстановление позже. / BYDLO Helper is busy. Retry recovery later."
        );
    } else if manual
        && report.restored.is_empty()
        && report.skipped.is_empty()
        && report.retry.is_empty()
    {
        println!("Нечего восстанавливать / Nothing to restore");
    }
    for (label, items) in [
        ("Восстановлено / Restored", &report.restored),
        (
            "Пропущено, значение изменилось / Skipped, value changed",
            &report.skipped,
        ),
        ("Повторите восстановление / Retry recovery", &report.retry),
    ] {
        for resource in items {
            let item = match resource {
                Resource::Proxy => "Прокси / Proxy",
                Resource::Dns => "DNS",
                Resource::Route => "Маршрут / Route",
                Resource::Tun => "TUN",
            };
            println!("{label} — {item}");
        }
    }
    if report.retry.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn linux_root_cannot_reach_recovery_or_the_display() {
        assert_eq!(
            start_desktop(true, || panic!("desktop startup must not run")),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn regular_user_gets_the_desktop_exit_status() {
        assert_eq!(
            start_desktop(false, || ExitCode::from(7)),
            ExitCode::from(7)
        );
    }
}
