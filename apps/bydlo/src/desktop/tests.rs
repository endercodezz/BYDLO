mod controls;

use super::*;
use super::{
    generated::ProfileRow,
    import::{Import, ProfileUpdate},
    tools::{telegram, zapret},
    updates::format_request,
};
use bydlo_runtime::network::{Purpose, Request, RequestLog};
use bydlo_runtime::storage::{Accent, Language as AppLanguage, Theme};

#[test]
fn a_hidden_window_has_no_frequent_timer() {
    let second = Duration::from_secs(1);
    assert!(pause(true, false) < second);
    assert!(pause(false, true) >= second);
    assert!(pause(false, false) >= second * 10);
}

#[tokio::test]
async fn a_change_and_the_end_of_a_source_ask_for_a_step() {
    let wake = Wake::default();
    let (source, changes) = tokio::sync::watch::channel(0);
    wake.follow(changes);
    tokio::task::yield_now().await;
    source.send_replace(1);
    wake.0.notified().await;
    drop(source);
    wake.0.notified().await;
}

fn snapshot(ui: &Desktop, shot: i32, width: f32, height: f32) {
    ui.window().set_size(slint::LogicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    // Advance the mock clock through both the page change and its transition.
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(32));
    slint::platform::update_timers_and_animations();
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
    slint::platform::update_timers_and_animations();
    let image = ui.window().take_snapshot().unwrap();
    assert_eq!(
        (image.width(), image.height()),
        (width as u32, height as u32)
    );
    if let Some(dir) = std::env::var_os("BYDLO_SCREENSHOTS") {
        // English shots live in `en/`, so one run refreshes both sets.
        let mut dir = std::path::PathBuf::from(dir);
        if ui.prefs().language == Some(AppLanguage::En) {
            dir.push("en");
        }
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("desktop-{shot}.png"));
        let mut encoder = png::Encoder::new(
            std::fs::File::create(path).unwrap(),
            image.width(),
            image.height(),
        );
        encoder.set_color(png::ColorType::Rgba);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(image.as_bytes())
            .unwrap();
    }
}

/// Positions that must not move when the connection phase changes (#669).
fn layout(ui: &Desktop, width: f32, height: f32) -> Vec<(f32, f32, f32, f32)> {
    use i_slint_backend_testing::ElementHandle;
    ui.window().set_size(slint::LogicalSize::new(width, height));
    slint::platform::update_timers_and_animations();
    let wide = width >= 740.;
    let ids = [
        "Desktop::dial",
        if wide {
            "Desktop::routes"
        } else {
            "Desktop::footer"
        },
    ];
    ids.iter()
        .map(|id| {
            let element = ElementHandle::find_by_element_id(ui, id)
                .next()
                .unwrap_or_else(|| panic!("{id} at {width}x{height}"));
            let (p, s) = (element.absolute_position(), element.size());
            (p.x, p.y, s.width, s.height)
        })
        .collect()
}

fn click(ui: &Desktop, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    let button = PointerEventButton::Left;
    ui.window()
        .dispatch_event(WindowEvent::PointerMoved { position });
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(50));
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
}

/// Element queries skip what a ScrollView clips, so make the window as tall as any page.
fn show_whole_page(ui: &Desktop) {
    ui.window().set_size(slint::LogicalSize::new(820., 4000.));
    slint::platform::update_timers_and_animations();
}

/// Activate a button as assistive technology does.
#[track_caller]
fn press(ui: &Desktop, label: &str) {
    use i_slint_backend_testing::{AccessibleRole, ElementQuery};
    ElementQuery::from_root(ui)
        .match_accessible_role(AccessibleRole::Button)
        .match_accessible_label(label)
        .find_first()
        .unwrap_or_else(|| panic!("no button “{label}”"))
        .invoke_accessible_default_action();
    // Run the change handlers of the new state.
    slint::platform::update_timers_and_animations();
}

fn key(ui: &Desktop, key: slint::platform::Key) {
    use slint::platform::WindowEvent;
    let text = slint::SharedString::from(key);
    let window = ui.window();
    window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    window.dispatch_event(WindowEvent::KeyReleased { text });
    slint::platform::update_timers_and_animations();
}

fn shows(ui: &Desktop, text: &str) -> bool {
    i_slint_backend_testing::ElementHandle::find_by_accessible_label(ui, text)
        .next()
        .is_some()
}

/// #926: a subscription is removed only after a question with its name and size.
fn removing_a_subscription_needs_consent(ui: &Desktop) {
    let calls = Rc::new(RefCell::new(Vec::new()));
    let log = calls.clone();
    ui.on_subscription(move |index, remove, _, _| log.borrow_mut().push((index, remove)));
    let names = ["Работа", "Дом"].map(slint::SharedString::from).to_vec();
    ui.set_subscription_names(Rc::new(slint::VecModel::from(names)).into());
    ui.set_subscription_sizes(Rc::new(slint::VecModel::from(vec![12, 3])).into());
    for (language, remove, question, cancel, confirm) in [
        (
            Language::Ru,
            "Удалить с серверами…",
            "«Работа», её сохранённая ссылка и серверы (12) будут удалены с этого устройства. \
             Показать ссылку ещё раз BYDLO не сможет.",
            "Отмена",
            "Удалить",
        ),
        (
            Language::En,
            "Remove with servers…",
            "“Работа”, its saved URL and its servers (12) will be removed from this device. \
             BYDLO cannot show the URL again.",
            "Cancel",
            "Remove",
        ),
    ] {
        ui.invoke_select_language(language);
        ui.set_subscriptions_open(true);
        slint::platform::update_timers_and_animations();
        press(ui, remove);
        assert!(shows(ui, question));
        assert!(calls.borrow().is_empty());
        if language == Language::Ru {
            snapshot(ui, 49, 380., 640.);
        }
        // Back to the list, which is still open.
        press(ui, cancel);
        assert!(ui.get_subscriptions_open() && !shows(ui, question));
        assert!(calls.borrow().is_empty());
        press(ui, remove);
        press(ui, confirm);
        assert!(!ui.get_subscriptions_open());
        assert_eq!(calls.take(), [(0, true)]);
    }
    // A changed list withdraws the question: its row may belong to another subscription.
    ui.invoke_select_language(Language::Ru);
    ui.set_subscriptions_open(true);
    slint::platform::update_timers_and_animations();
    press(ui, "Удалить с серверами…");
    ui.set_profiles(Default::default());
    slint::platform::update_timers_and_animations();
    assert!(!shows(ui, "Удалить подписку?") && ui.get_subscriptions_open());
    ui.set_subscriptions_open(false);
    ui.set_subscription_names(Default::default());
    ui.set_subscription_sizes(Default::default());
    slint::platform::update_timers_and_animations();
}

/// #929: an error is named in the dialog, and the typed name and address stay.
fn a_failed_subscription_can_be_corrected(ui: &Desktop) {
    use bydlo_runtime::profiles::subscriptions::Error;
    use i_slint_backend_testing::ElementHandle;
    let calls = Rc::new(RefCell::new(Vec::new()));
    let log = calls.clone();
    ui.on_subscription(move |index, _, name, url| {
        log.borrow_mut()
            .push((index, name.to_string(), url.to_string()))
    });
    let (mock, safe) = (ui.get_mock(), ui.get_safe());
    ui.set_mock(false);
    ui.set_safe(false);
    ui.invoke_select_language(Language::Ru);
    ui.set_subscriptions_open(true);
    slint::platform::update_timers_and_animations();
    let field = |label: &str| {
        ElementHandle::find_by_accessible_label(ui, label)
            .find(|e| e.accessible_value().is_some())
            .unwrap_or_else(|| panic!("no field “{label}”"))
    };
    field("Название новой подписки").set_accessible_value("Дом");
    field("Ссылка HTTPS").set_accessible_value("https://example.org/token");
    slint::platform::update_timers_and_animations();
    for (error, text) in [
        (
            Error::Invalid,
            "Проверьте подписку: адрес начинается с https://, а название не занято другой подпиской.",
        ),
        (
            Error::Offline,
            "Не удалось связаться с сервером подписки. Проверьте сеть и адрес и повторите попытку.",
        ),
        (
            Error::Status(302),
            "Адрес подписки перенаправляет на другой (HTTP 302). Запросите у владельца подписки конечный адрес.",
        ),
        (
            Error::Status(503),
            "Сервер подписки отклонил запрос (HTTP 503). Повторите позже или обратитесь к владельцу подписки.",
        ),
        (
            Error::NoServers,
            "В подписке нет серверов, которые поддерживает BYDLO.",
        ),
    ] {
        press(ui, "Добавить");
        let sent = (-1, "Дом".into(), "https://example.org/token".into());
        assert_eq!(calls.take(), [sent]);
        assert!(ui.get_subscriptions_open());
        let notice = ui.subscription_error(error);
        ui.set_notice(notice);
        assert!(shows(ui, text), "{text}");
    }
    // Cancelling clears the message and the fields.
    press(ui, "Отмена");
    assert_eq!(ui.get_notice(), Notice::None);
    slint::platform::update_timers_and_animations();
    let closed = ElementHandle::find_by_accessible_label(ui, "Ссылка HTTPS").next();
    assert!(closed.is_none());
    ui.set_subscriptions_open(true);
    slint::platform::update_timers_and_animations();
    assert_eq!(field("Ссылка HTTPS").accessible_value().unwrap(), "");
    ui.set_subscriptions_open(false);
    ui.set_mock(mock);
    ui.set_safe(safe);
    slint::platform::update_timers_and_animations();
}

/// #941: the wait at launch has a name, and another profile ends it.
fn waiting_for_the_network_can_be_replaced(ui: &Desktop) {
    use i_slint_backend_testing::{AccessibleRole, ElementHandle};
    let profile = |name: &str| ProfileRow {
        name: name.into(),
        protocol: "SOCKS".into(),
    };
    let rows = vec![profile("Первый"), profile("Второй")];
    show_whole_page(ui);
    ui.set_profiles(Rc::new(slint::VecModel::from(rows)).into());
    ui.set_selected(0);
    ui.invoke_select_language(Language::Ru);
    ui.set_phase(Phase::Connecting);
    let toggled = Rc::new(std::cell::Cell::new(0));
    let count = toggled.clone();
    ui.on_toggle(move || count.set(count.get() + 1));
    slint::platform::update_timers_and_animations();
    let choose = |name: &str| {
        ElementHandle::find_by_accessible_label(ui, &format!("{name}, SOCKS"))
            .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
            .unwrap_or_else(|| panic!("no row “{name}”"))
            .invoke_accessible_default_action();
    };
    choose("Второй");
    assert_eq!((ui.get_selected(), toggled.get()), (0, 0));
    assert_eq!(ui.get_status(), "Подключение…");
    ui.set_network_waiting(true);
    assert_eq!(ui.get_status(), "Ожидание сети…");
    choose("Первый");
    assert_eq!((ui.get_selected(), toggled.get()), (0, 0));
    choose("Второй");
    assert_eq!((ui.get_selected(), toggled.get()), (1, 1));
    ui.set_network_waiting(false);
    ui.set_phase(Phase::Idle);
    ui.set_selected(0);
}

/// #927: Escape and "Back" act as "Cancel", and the keyboard cannot leave an open dialog.
fn dialogs_keep_the_keyboard(ui: &Desktop) {
    use slint::platform::Key;
    type Dialog = (&'static str, fn(&Desktop), &'static str);
    let dialogs: [Dialog; 6] = [
        (
            "profile",
            |ui| press(ui, "Изменить профиль «Helsinki»"),
            "Имя профиля",
        ),
        (
            "share",
            |ui| {
                press(ui, "Изменить профиль «Helsinki»");
                press(ui, "Ссылка или QR-код…");
            },
            "Скопировать ссылку",
        ),
        (
            "subscriptions",
            |ui| ui.set_subscriptions_open(true),
            "Ссылка HTTPS",
        ),
        ("login", |ui| ui.set_login_open(true), "Имя пользователя"),
        (
            "migration",
            |ui| ui.set_migration_step(super::generated::MigrationStep::Confirm),
            "Перенести",
        ),
        ("transfer", |ui| ui.set_transfer_step(1), "Повторите пароль"),
    ];
    show_whole_page(ui);
    ui.invoke_select_language(Language::Ru);
    ui.set_page(0);
    let toggled = Rc::new(std::cell::Cell::new(0));
    let count = toggled.clone();
    ui.on_toggle(move || count.set(count.get() + 1));
    let logins = Rc::new(std::cell::Cell::new(0));
    let count = logins.clone();
    ui.on_login_cancel(move || count.set(count.get() + 1));
    for (name, open, content) in dialogs {
        let show = || {
            open(ui);
            slint::platform::update_timers_and_animations();
            assert!(shows(ui, content), "{name} is closed");
        };
        for close in [Key::Escape, Key::Back] {
            for step in [Key::Tab, Key::Backtab] {
                // More steps than any dialog has controls.
                for steps in 0..12 {
                    show();
                    for _ in 0..steps {
                        key(ui, step);
                    }
                    key(ui, close);
                    assert!(!shows(ui, content), "{name} after {steps} steps");
                }
            }
        }
    }
    assert_eq!((toggled.get(), logins.get()), (0, 48));
    // #1005: a login that cannot be used does not lose the chosen file.
    let usable = Rc::new(std::cell::Cell::new(false));
    let answer = usable.clone();
    ui.on_login_submit(move |_, _| answer.get());
    let reason = "Логин OpenVPN не указан или содержит недопустимые символы.";
    ui.set_login_open(true);
    slint::platform::update_timers_and_animations();
    assert!(!shows(ui, reason));
    press(ui, "Сохранить");
    assert!(ui.get_login_open() && shows(ui, reason));
    usable.set(true);
    press(ui, "Сохранить");
    assert!(!ui.get_login_open() && !shows(ui, reason));
    assert_eq!(logins.get(), 48);
    // The question about a deletion replaces the button that opened it.
    press(ui, "Изменить профиль «Helsinki»");
    press(ui, "Удалить…");
    key(ui, Key::Escape);
    assert!(!shows(ui, "Удалить профиль?"));
    // A running operation keeps its dialog.
    ui.set_transfer_step(1);
    ui.set_transfer_busy(true);
    slint::platform::update_timers_and_animations();
    for close in [Key::Escape, Key::Back] {
        key(ui, close);
        assert_eq!(ui.get_transfer_step(), 1);
    }
    ui.set_transfer_busy(false);
    slint::platform::update_timers_and_animations();
    key(ui, Key::Escape);
    assert_eq!(ui.get_transfer_step(), 0);
    // Without a dialog "Back" returns to the first page.
    for page in [1, 2, 0] {
        ui.set_page(page);
        slint::platform::update_timers_and_animations();
        key(ui, Key::Back);
        assert_eq!(ui.get_page(), 0);
    }
    assert_eq!(toggled.get(), 0);
}

/// #942: a missing excluded app is named in Settings and next to an active connection.
fn missing_excluded_apps_are_shown(ui: &Desktop) {
    let text = "Не найдены на устройстве: org.example.typo. Приложение с опечаткой в имени \
                пакета пойдёт через VPN. Сюда могут попасть и приложения без значка в меню.";
    let device = ui.get_device_mode();
    show_whole_page(ui);
    ui.set_android(true);
    ui.set_device_mode_available(true);
    ui.set_page(2);
    press(ui, "Дополнительно");
    assert!(!shows(ui, text));
    // Without a connection only Settings warn.
    ui.show_missing_apps("org.example.typo");
    assert!(shows(ui, text));
    assert_eq!(ui.get_notice(), Notice::None);
    press(ui, "Скрыть дополнительные");
    ui.set_page(0);
    ui.set_phase(Phase::Connected);
    // The local proxy has no exclusions of apps.
    ui.set_device_mode(false);
    ui.show_missing_apps("");
    ui.show_missing_apps("org.example.typo");
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_device_mode(true);
    ui.show_missing_apps("");
    ui.show_missing_apps("org.example.typo");
    assert_eq!(ui.get_notice(), Notice::MissingApps);
    assert!(!ui.get_connection_error() && shows(ui, text));
    // A dismissed warning does not return with the window.
    ui.set_notice(Notice::None);
    ui.show_missing_apps("org.example.typo");
    assert_eq!(ui.get_notice(), Notice::None);
    // It goes away with its reason and never hides another message.
    ui.set_notice(Notice::MissingApps);
    ui.show_missing_apps("");
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_notice(Notice::ConnectionFailed);
    ui.show_missing_apps("org.example.typo");
    assert_eq!(ui.get_notice(), Notice::ConnectionFailed);
    ui.show_missing_apps("");
    ui.set_notice(Notice::None);
    ui.set_phase(Phase::Idle);
    ui.set_device_mode(device);
    ui.set_device_mode_available(desktop::DEVICE_MODE);
    ui.set_android(false);
}

/// #1069: the routing line names only the exclusions that the selected profile applies.
fn routing_names_only_applied_rules(ui: &Desktop) {
    // The routing line in Russian and English, indexed as the cases below expect.
    const LINES: [(&str, &str); 5] = [
        ("Все домены", "All domains"),
        ("Кроме .ru, .su, .рф", "Except .ru, .su, .рф"),
        ("Кроме .ru, .su, .рф и своего списка", "Except .ru, .su, .рф and my list"),
        ("Кроме своего списка", "Except my list"),
        ("По профилю", "By profile"),
    ];
    const ALL: usize = 0;
    const EXCEPT_RU: usize = 1;
    const EXCEPT_RU_LIST: usize = 2;
    const LIST: usize = 3;
    const PROFILE: usize = 4;
    // Protocol, Android, whole device, .ru exclusion, domains, apps, and the line shown.
    let cases = [
        ("SOCKS", false, false, false, "", "", ALL),
        ("SOCKS", false, false, true, "", "", EXCEPT_RU),
        ("SOCKS", false, false, true, "bank.example", "", EXCEPT_RU_LIST),
        ("AmneziaWG", false, false, false, "", "", PROFILE),
        ("AmneziaWG", false, false, true, "bank.example", "org.example.app", PROFILE),
        ("OpenVPN", false, false, true, "bank.example", "", PROFILE),
        ("SOCKS", true, false, false, "", "org.example.app", ALL),
        ("SOCKS", true, true, false, "", "org.example.app", LIST),
        ("OpenVPN", true, true, true, "bank.example", "", EXCEPT_RU_LIST),
        ("OpenVPN", true, true, false, "", "", ALL),
        ("AmneziaWG", true, true, false, "", "", PROFILE),
        ("AmneziaWG", true, true, true, "bank.example", "", PROFILE),
        ("AmneziaWG", true, true, true, "bank.example", "org.example.app", LIST),
    ];
    let profile = |protocol: &str| -> slint::ModelRc<ProfileRow> {
        Rc::new(slint::VecModel::from(vec![ProfileRow {
            name: "P".into(),
            protocol: protocol.into(),
        }]))
        .into()
    };
    let saved = (
        ui.get_android(),
        ui.get_device_mode(),
        ui.get_device_mode_available(),
        ui.get_except_ru(),
        ui.get_net_domains(),
        ui.get_net_apps(),
        ui.get_profiles(),
        ui.get_selected(),
    );
    show_whole_page(ui);
    ui.set_phase(Phase::Idle);
    ui.set_device_mode_available(true);
    for language in [Language::Ru, Language::En] {
        ui.invoke_select_language(language);
        for (protocol, android, device, except, domains, apps, line) in cases {
            ui.set_android(android);
            ui.set_device_mode(device);
            ui.set_except_ru(except);
            ui.set_net_domains(domains.into());
            ui.set_net_apps(apps.into());
            ui.set_profiles(profile(protocol));
            ui.set_selected(0);
            // Narrow puts the line in the footer, wide in the page: both must agree.
            for width in [820., 380.] {
                ui.window().set_size(slint::LogicalSize::new(width, 4000.));
                slint::platform::update_timers_and_animations();
                for (index, text) in LINES.iter().enumerate() {
                    let label = if language == Language::Ru {
                        text.0
                    } else {
                        text.1
                    };
                    assert_eq!(
                        shows(ui, label),
                        index == line,
                        "{protocol}, Android {android}, whole device {device}, \
                         .ru {except}, domains “{domains}”, apps “{apps}”, {width} px"
                    );
                }
            }
        }
    }
    let (android, device, available, except, domains, apps, profiles, selected) = saved;
    ui.invoke_select_language(Language::Ru);
    ui.set_android(android);
    ui.set_device_mode(device);
    ui.set_device_mode_available(available);
    ui.set_except_ru(except);
    ui.set_net_domains(domains);
    ui.set_net_apps(apps);
    ui.set_profiles(profiles);
    ui.set_selected(selected);
    show_whole_page(ui);
}

/// #931: a screen reader names every field and list, on every page and sheet.
fn fields_and_lists_are_named(ui: &Desktop) {
    use i_slint_backend_testing::{AccessibleRole, ElementQuery};
    let mut seen = std::collections::BTreeSet::new();
    let mut collect = |place: &str, count: usize| {
        slint::platform::update_timers_and_animations();
        let fields: Vec<_> = [AccessibleRole::TextInput, AccessibleRole::Combobox]
            .into_iter()
            .flat_map(|role| {
                ElementQuery::from_root(ui)
                    .match_accessible_role(role)
                    .find_all()
            })
            .collect();
        assert_eq!(fields.len(), count, "{place}");
        for field in fields {
            let label = field.accessible_label().unwrap_or_default();
            let hint = field.accessible_placeholder_text().unwrap_or_default();
            assert!(!label.is_empty(), "no label in {place}, hint “{hint}”");
            seen.insert(label.to_string());
        }
    };
    let (mock, zapret) = (ui.get_mock(), ui.get_zap_supported());
    let (available, device) = (ui.get_device_mode_available(), ui.get_device_mode());
    show_whole_page(ui);
    ui.invoke_select_language(Language::Ru);
    ui.set_mock(false);
    ui.set_zap_supported(true);
    ui.set_device_mode_available(true);
    ui.set_device_mode(true);
    ui.set_page(1);
    // TgWsProxy first, then Zapret: an open section names its button differently.
    press(ui, "Дополнительно");
    press(ui, "Дополнительно");
    collect("tools", 8);
    // tpws on macOS has no game filter.
    ui.set_zap_tpws(true);
    collect("tools with tpws", 7);
    ui.set_zap_tpws(false);
    ui.set_page(2);
    press(ui, "Дополнительно");
    collect("settings", 7);
    ui.set_android(true);
    collect("Android settings", 7);
    ui.set_android(false);
    press(ui, "Скрыть дополнительные");
    ui.set_page(1);
    press(ui, "Скрыть дополнительные");
    press(ui, "Скрыть дополнительные");
    ui.set_page(0);
    collect("VPN", 0);
    // #932: Android has no counters, so it shows no empty ones.
    ui.set_phase(Phase::Connected);
    for android in [true, false] {
        ui.set_android(android);
        slint::platform::update_timers_and_animations();
        for title in ["Получено", "Отправлено"] {
            assert_eq!(shows(ui, title), !android, "{title}");
        }
        assert!(shows(ui, "Время"));
    }
    ui.set_phase(Phase::Idle);
    let names = vec![slint::SharedString::from("A")];
    ui.set_subscription_names(Rc::new(slint::VecModel::from(names)).into());
    ui.set_subscriptions_open(true);
    collect("subscriptions", 3);
    ui.set_subscriptions_open(false);
    ui.set_subscription_names(Default::default());
    ui.set_login_open(true);
    collect("OpenVPN login", 2);
    ui.set_login_open(false);
    ui.set_transfer_step(1);
    collect("transfer", 2);
    ui.set_transfer_step(0);
    snapshot(ui, 50, 820., 580.);
    press(ui, "Изменить профиль «Helsinki»");
    collect("profile", 1);
    press(ui, "Отмена");
    for label in [
        "Стратегия",
        "Язык",
        "Тема",
        "Подписка",
        "Имя профиля",
        "Пароль",
        "Приложения вне VPN (имена пакетов через запятую)",
    ] {
        assert!(seen.contains(label), "{label} in {seen:?}");
    }
    ui.set_mock(mock);
    ui.set_zap_supported(zapret);
    ui.set_device_mode_available(available);
    ui.set_device_mode(device);
}

#[test]
fn mock_desktop_session() {
    use i_slint_backend_testing::{TestingBackend, TestingBackendOptions};
    slint::platform::set_platform(Box::new(TestingBackend::new(TestingBackendOptions {
        mock_time: true,
        threading: false,
        renderer_name: Some("software".into()),
    })))
    .unwrap();
    let runtime = Runtime::new().unwrap();
    let _guard = runtime.enter();
    let policy = SafetyPolicy::from_sources(|_| None, ["--mock"]);
    let ui = Desktop::new().unwrap();
    assert!(!ui.get_autostart_available());
    assert!(desktop::refresh_autostart(policy).is_err());
    assert_eq!(
        desktop::autostart_enabled(policy).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let imported = Settings {
        language: Some(AppLanguage::En),
        theme: Theme::Dark,
        accent: Accent::JADE,
        reduce_motion: true,
        ..Settings::default()
    };
    ui.configure(&imported).unwrap();
    assert_eq!(ui.get_status(), "Disconnected");
    assert_eq!(ui.prefs(), imported);
    let metrics = ui.global::<super::generated::Metrics>();
    assert_eq!(metrics.get_motion_scale(), 0.0);
    ui.set_reduce_motion(false);
    assert_eq!(metrics.get_motion_scale(), 1.0);
    assert!(!ui.prefs().reduce_motion);
    assert_eq!(ui.get_app_version(), bydlo_runtime::VERSION);
    ui.set_nix_package(true);
    assert!(ui.get_nix_update().contains("To update"));
    ui.apply_language(Language::Ru).unwrap();
    assert!(ui.get_nix_update().contains("Для обновления"));
    ui.apply_language(Language::En).unwrap();
    ui.set_nix_package(false);
    assert!(ui.get_nix_update().is_empty());
    // #702: the mode switch, device-only protocols and platforms without TUN.
    let rows = |protocol: &str| -> slint::ModelRc<ProfileRow> {
        Rc::new(slint::VecModel::from(vec![ProfileRow {
            name: "P".into(),
            protocol: protocol.into(),
        }]))
        .into()
    };
    ui.set_selected(0);
    ui.set_profiles(rows("VLESS"));
    ui.set_device_mode_available(true);
    assert!(!ui.get_device_active());
    ui.set_device_mode(true);
    assert!(ui.get_device_active());
    assert!(ui.prefs().device_mode);
    ui.set_device_mode(false);
    for protocol in ["OpenVPN", "AmneziaWG"] {
        ui.set_profiles(rows(protocol));
        assert!(ui.get_device_active(), "{protocol} is device-only");
    }
    // The user's own JSON stays a local proxy, also when the default is "whole device".
    ui.set_device_mode_available(true);
    ui.set_device_mode(true);
    for protocol in ["sing-box JSON", "Xray JSON"] {
        ui.set_profiles(rows(protocol));
        assert!(!ui.get_device_active(), "{protocol} is proxy-only");
    }
    ui.set_device_mode(false);
    // #784: a chosen engine file is saved, and an empty one means the bundled engine.
    ui.set_own_xray("/opt/xray".into());
    let paths = ui.prefs().engine_paths;
    assert_eq!(
        (paths.sing_box, paths.xray),
        (None, Some("/opt/xray".into()))
    );
    ui.show_settings(&Settings::default()).unwrap();
    assert!(ui.get_own_xray().is_empty());
    ui.show_settings(&imported).unwrap();
    ui.set_profiles(rows("VLESS"));
    ui.set_device_mode_available(false);
    ui.set_device_mode(true);
    assert!(!ui.get_device_active(), "no TUN on this platform");
    ui.set_device_mode(false);
    ui.set_device_mode_available(desktop::DEVICE_MODE);
    ui.set_profiles(Default::default());
    ui.set_notice(Notice::HelperRequired);
    assert!(ui.get_connection_error());
    ui.set_notice(Notice::VersionMismatch);
    assert!(ui.get_connection_error());
    ui.set_notice(Notice::None);
    // #773, #785: a bad value is named and nothing changes; a good one reaches every label.
    assert_eq!(ui.get_local_proxy(), "127.0.0.1:10808");
    ui.set_draft_port("80".into());
    ui.set_draft_domains("bank.example".into());
    ui.invoke_save_network();
    assert_eq!(ui.get_notice(), Notice::InvalidPort);
    assert_eq!(ui.prefs().network, Default::default());
    ui.set_draft_port("2080".into());
    ui.set_draft_dns("localhost".into());
    ui.invoke_save_network();
    assert_eq!(ui.get_notice(), Notice::InvalidDns);
    ui.set_draft_dns("9.9.9.9".into());
    ui.invoke_save_network();
    assert_eq!(ui.get_notice(), Notice::NetworkSaved);
    assert_eq!(ui.get_local_proxy(), "127.0.0.1:2080");
    let saved = ui.prefs();
    assert!(saved.network.domains.contains("bank.example"));
    assert_eq!(saved.network.dns, Some([9, 9, 9, 9].into()));
    ui.set_notice(Notice::None);
    // Every engine of this platform is listed with its version and license, never a URL.
    let rows = super::components::rows();
    assert_eq!(slint::Model::row_count(&ui.get_components()), rows.len());
    for id in [Id::SingBox, Id::Xray] {
        let package = Package::current(id).unwrap();
        assert!(
            rows.iter()
                .any(|row| row.details.contains(package.version())
                    && row.details.contains(package.license())
                    && !row.details.contains("https://"))
        );
    }
    // A test binary has no release archive next to it.
    assert!(rows.iter().all(|row| !row.bundled));
    ui.configure(&Settings::default()).unwrap();
    assert_eq!(ui.get_status(), "Отключено");
    let request = Request {
        time: std::time::UNIX_EPOCH + Duration::from_secs(3723),
        purpose: Purpose::Latency,
        host: "example.org".into(),
    };
    assert_eq!(
        format_request(&ui, &request),
        "01:02:03 UTC · Задержка · example.org"
    );
    assert_eq!(ui.menu().labels, ["Открыть", "Подключить", "Выйти"]);
    ui.invoke_select_language(Language::En);
    assert_eq!(ui.get_status(), "Disconnected");
    assert_eq!(ui.prefs().language, Some(AppLanguage::En));
    assert_eq!(
        format_request(&ui, &request),
        "01:02:03 UTC · Latency · example.org"
    );
    assert_eq!(ui.menu().labels, ["Open", "Connect", "Quit"]);
    ui.set_connection_lost(true);
    assert_eq!(ui.menu().tooltip, "BYDLO · VPN connection lost.");
    ui.set_connection_lost(false);
    assert_eq!(ui.menu().tooltip, "BYDLO · Disconnected");
    ui.invoke_select_language(Language::Ru);
    assert_eq!(ui.get_status(), "Отключено");
    assert_eq!(ui.prefs().language, Some(AppLanguage::Ru));
    for phase in [Phase::Connecting, Phase::Connected, Phase::Stopping] {
        ui.set_phase(phase);
        assert!(!ui.get_can_manage_subscriptions());
    }
    ui.set_phase(Phase::Idle);
    ui.set_mock(true);
    assert!(!ui.get_can_manage_subscriptions());
    ui.set_windows(true);
    let mut vpn = Vpn::default();
    assert!(!ui.menu().enabled);
    assert_eq!(ui.get_phase(), Phase::Idle);
    assert_eq!(ui.get_notice(), Notice::None);
    // A late import result must preserve both session and preference errors.
    for notice in [Notice::ConnectionFailed, Notice::PreferencesSaveFailed] {
        ui.set_notice(notice);
        assert_eq!(
            ui.get_connection_error(),
            notice == Notice::ConnectionFailed
        );
        ui.apply_profiles(&mut vpn, Err(Notice::InvalidSubscription));
        assert_eq!(ui.get_notice(), notice);
    }
    ui.set_notice(Notice::None);
    vpn.profiles
        .append(
            desktop::parse_subscription(
                "socks://example.org:1080#Helsinki\nsocks://example.net:1080#Tokyo",
            )
            .unwrap(),
        )
        .unwrap();
    ui.show_profiles(&vpn.profiles, 0);
    ui.set_selected(1);
    ui.show().unwrap();

    let store = Store::at("unused".into());
    // The tray menu follows the window without a timer.
    let changed = Rc::new(std::cell::Cell::new(0));
    let count = changed.clone();
    ui.on_tray_changed(move || count.set(count.get() + 1));
    slint::platform::update_timers_and_animations();
    let before = changed.get();
    ui.set_selected(2);
    assert!(!ui.menu().enabled);
    slint::platform::update_timers_and_animations();
    assert_eq!(changed.get(), before + 1);
    ui.set_selected(1);
    ui.set_loading(true);
    assert!(!ui.menu().enabled);
    ui.set_loading(false);
    ui.set_theme(2);
    assert!(ui.menu().enabled);
    let sizes = [(820., 580.), (1000., 660.), (380., 660.), (420., 640.)];
    let idle: Vec<_> = sizes.iter().map(|&(w, h)| layout(&ui, w, h)).collect();
    // Moved strings keep their translation (the context is the component name).
    assert!(
        i_slint_backend_testing::ElementHandle::find_by_accessible_label(&ui, "Маршрутизация")
            .next()
            .is_some()
    );
    let stable = |ui: &Desktop| {
        for (&(w, h), before) in sizes.iter().zip(&idle) {
            assert_eq!(&layout(ui, w, h), before, "{:?} at {w}x{h}", ui.get_phase());
        }
    };
    vpn.toggle(&ui, policy, &store);
    assert_eq!(ui.get_phase(), Phase::Connecting);
    stable(&ui);
    snapshot(&ui, 14, 820., 580.);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ui.get_phase(), Phase::Connected);
    stable(&ui);
    assert_eq!(ui.get_received(), "—");
    assert_eq!(ui.get_sent(), "—");
    assert_eq!(ui.menu().labels[1], "Отключить");
    ui.show_telegram(bydlo_runtime::tg_ws::Form {
        port: "2443".into(),
        listen: "192.168.1.20".into(),
        ..Default::default()
    });
    assert_eq!(ui.get_tg_port(), "2443");
    ui.set_tg_listen("10.0.0.1".into());
    ui.invoke_reset_telegram();
    assert_eq!(ui.get_tg_listen(), "192.168.1.20");
    let rotations = Rc::new(std::cell::Cell::new(0));
    let observed = rotations.clone();
    ui.on_telegram_key(move || {
        observed.set(observed.get() + 1);
    });
    ui.invoke_decide_telegram_key(false);
    assert_eq!(rotations.get(), 0);
    ui.invoke_decide_telegram_key(true);
    assert_eq!(rotations.get(), 1);
    let tg = telegram(
        &ui,
        policy,
        Arc::new(Store::at("unused".into())),
        None,
        Wake::default(),
    );
    ui.invoke_telegram();
    assert!(ui.get_tg() && tg.borrow().is_none());
    let zap = zapret(&ui, Wake::default());
    ui.invoke_zapret();
    zap(&ui);
    assert!(ui.get_zap() && !ui.get_zap_busy());
    ui.invoke_zapret();
    assert!(!ui.get_zap());
    // Shots 6..9 illustrate the README files, so they are taken in both languages.
    let shots = (0..9)
        .chain(16..19)
        .map(|shot| (shot, (3..6).contains(&shot)));
    for (shot, english) in shots.chain((6..9).map(|shot| (shot, true))) {
        let (width, height) = match shot {
            0..=2 => (1000., 660.),
            16..=18 => (820., 580.),
            3..=5 => (380., 580.),
            _ => (420., 640.),
        };
        let page = if shot >= 16 { shot - 16 } else { shot % 3 };
        ui.set_page(page);
        let language = if english { Language::En } else { Language::Ru };
        ui.invoke_select_language(language);
        assert_eq!(
            ui.menu().labels[1],
            if language == Language::En {
                "Disconnect"
            } else {
                "Отключить"
            }
        );
        ui.set_theme(if shot < 3 || shot == 6 { 2 } else { 1 });
        snapshot(&ui, shot, width, height);
    }
    ui.set_page(0);
    let chosen = Rc::new(std::cell::Cell::new(-1));
    let selection = chosen.clone();
    ui.on_import_source(move |i| selection.set(i));
    for (shot, w, h, x, y, source) in [
        (20, 820., 580., 776., 99., 0),
        (21, 380., 580., 348., 309., 1),
        (22, 420., 640., 388., 339., 2),
    ] {
        ui.set_theme(if shot == 20 {
            2
        } else if shot == 21 {
            1
        } else {
            0
        });
        ui.invoke_select_language(if shot == 22 {
            Language::En
        } else {
            Language::Ru
        });
        ui.set_tinted(shot == 22);
        snapshot(&ui, shot + 3, w, h);
        click(&ui, x, y);
        snapshot(&ui, shot, w, h);
        click(&ui, x - 75., y + 71. + 36. * source as f32);
        assert_eq!(chosen.get(), source);
    }
    ui.invoke_select_language(Language::Ru);
    ui.set_tinted(false);
    ui.set_theme(2);
    let session = vpn.session.as_ref().unwrap().task.id();
    for (input, notice, count) in [
        ("socks://example.com:1080#Test", Notice::ProfilesAdded, 3),
        (
            "socks://example.com:1080#Test",
            Notice::DuplicateProfiles,
            3,
        ),
        ("invalid", Notice::InvalidSubscription, 3),
        (
            "socks://example.com:1080#Test\ninvalid\nsocks://example.org:1234#Other",
            Notice::ImportReport,
            4,
        ),
    ] {
        ui.set_loading(true);
        assert!(ui.menu().enabled);
        let result = ProfileUpdate::prepare(
            vpn.profiles.clone(),
            None,
            Import::Clipboard(input.into()),
            Some(ui.get_selected() as usize),
        );
        ui.apply_profiles(&mut vpn, result);
        vpn.poll(&ui);
        assert_eq!(ui.get_phase(), Phase::Connected);
        assert_eq!(ui.get_selected(), 1);
        assert_eq!(vpn.profiles.labels().len(), count);
        assert_eq!(ui.get_notice(), notice);
        assert_eq!(vpn.session.as_ref().unwrap().task.id(), session);
        if notice == Notice::ImportReport {
            assert_eq!(ui.get_import_invalid(), 1);
            assert_eq!(ui.get_import_duplicates(), 1);
        }
        if notice == Notice::ProfilesAdded {
            snapshot(&ui, 26, 820., 580.);
        }
    }
    ui.set_notice(Notice::None);
    ui.invoke_telegram();
    assert!(!ui.get_tg());
    vpn.toggle(&ui, policy, &store);
    assert_eq!(ui.get_phase(), Phase::Stopping);
    ui.set_page(0);
    stable(&ui);
    ui.set_theme(2);
    snapshot(&ui, 15, 380., 660.);
    assert!(!ui.menu().enabled);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Idle {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(ui.get_phase(), Phase::Idle);
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_page(0);
    ui.set_theme(2);
    snapshot(&ui, 12, 880., 600.);
    snapshot(&ui, 13, 380., 708.);
    snapshot(&ui, 27, 600., 640.);
    // Android hit targets (#675): 48 px, and the layout still fits a phone.
    ui.global::<super::generated::Metrics>().set_touch(true);
    snapshot(&ui, 28, 380., 720.);
    let add = i_slint_backend_testing::ElementHandle::find_by_element_id(&ui, "Desktop::add")
        .next()
        .unwrap();
    assert_eq!((add.size().width, add.size().height), (48., 48.));
    ui.set_page(2);
    snapshot(&ui, 29, 380., 720.);
    // The update check sits next to the page title, visible without scrolling and in full.
    let check = i_slint_backend_testing::ElementHandle::find_by_accessible_label(
        &ui,
        "Проверить обновления",
    )
    .next()
    .unwrap();
    let (place, size) = (check.absolute_position(), check.size());
    assert!(place.y + size.height < 120., "{place:?}");
    assert!(
        place.x > 100. && place.x + size.width <= 380.,
        "{place:?} {size:?}"
    );
    // Mock Mode disables the check, so its normal look needs its own shots.
    ui.set_mock(false);
    snapshot(&ui, 47, 380., 720.);
    ui.set_update_version("0.9.1".into());
    ui.set_update_state(super::generated::UpdateState::Available);
    ui.set_theme(1);
    snapshot(&ui, 48, 820., 580.);
    ui.set_theme(2);
    ui.set_update_state(super::generated::UpdateState::Idle);
    ui.set_mock(true);
    // .bydlo transfer sheets (#700): export form and import preview.
    ui.set_transfer_step(1);
    snapshot(&ui, 40, 380., 720.);
    ui.set_transfer_preview(
        std::rc::Rc::new(slint::VecModel::from(vec![
            slint::SharedString::from("Helsinki · SOCKS"),
            slint::SharedString::from("Tokyo · VLESS"),
        ]))
        .into(),
    );
    ui.set_transfer_has_appearance(true);
    ui.set_transfer_step(3);
    snapshot(&ui, 41, 600., 640.);
    ui.invoke_cancel_transfer();
    ui.set_transfer_step(0);
    // The migration sheet uses the selected language and never displays profile names.
    use super::generated::MigrationStep;
    use bydlo_runtime::migration::{NotMigrated, Report, Skipped};
    ui.set_migration_step(MigrationStep::Confirm);
    assert!(!ui.get_can_drop_file());
    snapshot(&ui, 42, 380., 640.);
    let mut report = Report {
        migrated: 2,
        already_present: 1,
        damaged_profiles: 1,
        skipped: vec![Skipped {
            name: "private".into(),
            reason: NotMigrated::VaultLocked,
        }],
        ..Report::default()
    };
    transfer::show_migration_report(&ui, &report);
    assert_eq!(ui.get_migration_step(), MigrationStep::Retry);
    assert!(ui.get_migration_pending());
    assert_eq!(
        ui.get_migration_summary().as_str(),
        "Перенесено: 2. Уже есть: 1. Пропущено: 2."
    );
    snapshot(&ui, 43, 380., 640.);
    ui.invoke_select_language(Language::En);
    report.skipped.clear();
    transfer::show_migration_report(&ui, &report);
    assert_eq!(ui.get_migration_step(), MigrationStep::Complete);
    assert!(!ui.get_migration_pending());
    assert_eq!(
        ui.get_migration_summary().as_str(),
        "Copied: 2. Already present: 1. Skipped: 1."
    );
    snapshot(&ui, 44, 380., 640.);
    ui.invoke_select_language(Language::Ru);
    ui.set_migration_step(MigrationStep::Closed);
    ui.set_page(0);
    ui.global::<super::generated::Metrics>().set_touch(false);
    // Any accent colour (#680): live edits wait for six digits, Enter
    // reports a bad value, and the saved seed keeps the exact text.
    let before = ui.prefs().accent;
    assert!(!ui.invoke_pick_accent("#1b6".into(), true));
    assert!(!ui.invoke_pick_accent("teal".into(), false));
    assert_eq!(ui.prefs().accent, before);
    assert!(ui.invoke_pick_accent("FFFF00".into(), true));
    assert_eq!(ui.get_accent_hex(), "#ffff00");
    assert_eq!(
        ui.prefs().accent,
        Accent(bydlo_runtime::color::Rgb(255, 255, 0))
    );
    // Pure yellow is darkened for light surfaces and kept readable.
    let light = ui.get_accent_light();
    assert!(light.red() == light.green() && light.blue() == 0 && light.red() < 200);
    ui.set_page(2);
    ui.set_theme(2);
    snapshot(&ui, 30, 820., 760.);
    assert!(ui.invoke_pick_accent("#b82b66".into(), false));
    ui.set_theme(1);
    snapshot(&ui, 31, 380., 760.);
    assert!(ui.invoke_pick_accent("#6d50cf".into(), false));
    assert_eq!(ui.prefs().accent, Accent::IRIS);
    ui.set_page(0);
    let result = ProfileUpdate::prepare(
        vpn.profiles.clone(),
        None,
        Import::Clipboard("socks://example.net:1234#Offline".into()),
        None,
    );
    ui.apply_profiles(&mut vpn, result);
    assert_eq!(ui.get_selected(), 4);
    assert_eq!(ui.get_notice(), Notice::None);
    ui.set_selected(1);
    ui.set_notice(Notice::ConnectionFailed);
    snapshot(&ui, 19, 740., 580.);
    ui.set_notice(Notice::None);
    ui.set_theme(1);
    snapshot(&ui, 9, 1000., 660.);
    ui.set_profiles(
        Rc::new(slint::VecModel::from(vec![ProfileRow {
            name: "A".repeat(80).into(),
            protocol: "SOCKS".into(),
        }]))
        .into(),
    );
    ui.set_selected(0);
    ui.set_notice(Notice::ProxyRecoveryRequired);
    snapshot(&ui, 10, 380., 580.);
    ui.set_profiles(Default::default());
    ui.set_notice(Notice::None);
    assert!(!ui.menu().enabled);
    snapshot(&ui, 11, 380., 580.);
    ui.show_profiles(&vpn.profiles, 0);
    removing_a_subscription_needs_consent(&ui);
    a_failed_subscription_can_be_corrected(&ui);
    waiting_for_the_network_can_be_replaced(&ui);
    ui.show_profiles(&vpn.profiles, 0);
    fields_and_lists_are_named(&ui);
    dialogs_keep_the_keyboard(&ui);
    missing_excluded_apps_are_shown(&ui);
    routing_names_only_applied_rules(&ui);
    controls::every_control_answers();
    // The language belongs to the process, and those windows were English.
    ui.invoke_select_language(Language::Ru);
    for _ in 0..25 {
        vpn.toggle(&ui, policy, &store);
        assert_eq!(ui.menu().labels[1], "Отключить");
        vpn.toggle(&ui, policy, &store);
        for _ in 0..100 {
            vpn.poll(&ui);
            if vpn.session.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(vpn.session.is_none() && vpn.previous.is_none());
        assert_eq!(ui.menu().labels[1], "Подключить");
    }
    // #770: results belong to rows, a new list forgets them, and Stop is immediate.
    use bydlo_runtime::latency::{Latency, Progress};
    let list = vpn.profiles.clone();
    ui.bind_latency(policy, RequestLog::default(), move || list.clone());
    assert!(ui.get_latency_available());
    ui.invoke_check_latency();
    assert!(ui.get_checking());
    ui.show_latency(Progress::Row(0, Latency::Millis(42)));
    ui.show_latency(Progress::Row(1, Latency::NoAnswer));
    ui.show_latency(Progress::Row(2, Latency::Unsupported));
    let results = |ui: &Desktop| slint::Model::iter(&ui.get_latency()).collect::<Vec<_>>();
    assert_eq!(results(&ui)[..4], [42, -1, -2, 0]);
    snapshot(&ui, 45, 820., 580.);
    ui.invoke_check_latency();
    assert!(!ui.get_checking());
    ui.show_profiles(&vpn.profiles, 0);
    assert!(results(&ui).is_empty());
    // #778: the clipboard is written only by "Copy link", and closing forgets the picture.
    let copied = Rc::new(RefCell::new(Vec::new()));
    let (list, clipboard) = (vpn.profiles.clone(), copied.clone());
    ui.bind_share(
        move || list.clone(),
        move |link| {
            clipboard.borrow_mut().push(link.expose().clone());
            true
        },
    );
    ui.set_sharing(0);
    assert!(!ui.get_can_drop_file());
    ui.invoke_share_link(0, true);
    assert!(ui.get_share_picture() && copied.borrow().is_empty());
    let side = ui.get_share_image().size();
    assert!(side.width == side.height && side.width > 8);
    snapshot(&ui, 46, 380., 640.);
    ui.invoke_share_link(0, false);
    assert_eq!(ui.get_sharing(), -1);
    assert_eq!(ui.get_notice(), Notice::LinkCopied);
    assert_eq!(*copied.borrow(), ["socks://example.org:1080#Helsinki"]);
    slint::platform::update_timers_and_animations();
    assert!(!ui.get_share_picture());
    ui.set_notice(Notice::None);
    let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let conf = format!(
        "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\nEndpoint=vpn.example.org:51820\nAllowedIPs=0.0.0.0/0\n"
    );
    let update = ProfileUpdate::prepare(vpn.profiles.clone(), None, Import::Clipboard(conf), None);
    ui.apply_profiles(&mut vpn, update);
    assert_eq!(
        vpn.profiles.labels().nth(ui.get_selected() as usize),
        Some(("vpn.example.org".into(), "AmneziaWG"))
    );
    vpn.toggle(&ui, policy, &store);
    for _ in 0..100 {
        vpn.poll(&ui);
        if ui.get_phase() == Phase::Connected {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ui.get_phase(), Phase::Connected);
    assert!(vpn.log.snapshot_since(0).is_none());
    vpn.stop(&runtime);
    ui.hide().unwrap();
    let weak = ui.as_weak();
    drop(ui);
    assert!(weak.upgrade().is_none());
}
