use crate::ui_helpers::{AppCtx, Field, RefreshSlot, prompt_fields};
use adw::prelude::*;
use aegis_core::{
    env::RealEnv,
    wallet::{self, recovery},
};
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use libadwaita as adw;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    Export,
    Verify,
    Restore,
}

pub(super) fn attach(
    ctx: &AppCtx,
    page: &adw::PreferencesPage,
    refresh: &RefreshSlot,
) -> gtk::Button {
    let group = adw::PreferencesGroup::builder()
        .title(tr("Wallet recovery"))
        .description(tr("The copy protects the keys. Keep the files of the vaults separately, and renew the copy when you add or change keys."))
        .build();
    page.add(&group);
    let add = |title: &str, body: &str, icon: &str, label: &str, op: Operation| {
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(body)
            .build();
        row.add_prefix(&super::icon(None, icon));
        let button = gtk::Button::with_label(label);
        button.set_valign(gtk::Align::Center);
        row.add_suffix(&button);
        row.set_activatable_widget(Some(&button));
        group.add(&row);
        let ctx = ctx.clone();
        let refresh = refresh.clone();
        button.connect_clicked(move |_| {
            let ctx = ctx.clone();
            let refresh = refresh.clone();
            gtk::glib::spawn_future_local(async move {
                let chooser = gtk::FileDialog::builder()
                    .title(title_for(op))
                    .modal(true)
                    .build();
                let file = if op == Operation::Export {
                    chooser.set_initial_name(Some("cartera-aegis.keyring"));
                    chooser.save_future(Some(&ctx.window)).await
                } else {
                    chooser.open_future(Some(&ctx.window)).await
                };
                match file {
                    Ok(file) => match file.path() {
                        Some(path) => ask(&ctx, refresh, op, path),
                        None => ctx.toast(tr("Choose a local file or a mounted device.")),
                    },
                    Err(e) if e.matches(gtk::DialogError::Dismissed) => (),
                    Err(e) => {
                        ctx.toast(&trf!("The file could not be selected. {error}", error = e))
                    }
                }
            });
        });
        button
    };
    let export = add(
        tr("Encrypted copy"),
        tr("Keep it on another device with a different password."),
        "document-save-as-symbolic",
        tr("Create copy…"),
        Operation::Export,
    );
    export.set_sensitive(false);
    add(
        tr("Check a copy"),
        tr("Checks the password and the keys without changing the wallet."),
        "emblem-ok-symbolic",
        tr("Check…"),
        Operation::Verify,
    );
    add(
        tr("Recover the keys"),
        tr("Uses the copy to regain access with a new master key."),
        "document-revert-symbolic",
        tr("Restore…"),
        Operation::Restore,
    );
    export
}

fn title_for(op: Operation) -> &'static str {
    match op {
        Operation::Export => tr("Create an encrypted copy"),
        Operation::Verify => tr("Check the copy"),
        Operation::Restore => tr("Restore the wallet"),
    }
}

fn ask(ctx: &AppCtx, refresh: RefreshSlot, op: Operation, path: PathBuf) {
    let replace = op == Operation::Restore && wallet::wallet_exists();
    let context = ctx.clone();
    let run = move |current: String, new: String| {
        let path = path.clone();
        let done = context.clone();
        let refresh = refresh.clone();
        context.toast(tr("Checking the keys…"));
        context.spawn_bg(
            move || match op {
                Operation::Export => recovery::export(&RealEnv,&path,&current,&new)
                    .map(|n|trf!("Keys saved and verified · {n}. Keep the recovery password apart from the copy.", n)),
                Operation::Verify => recovery::verify(&path,&current)
                    .map(|n|trf!("Keys verified · {n}. The current wallet is untouched.", n)),
                Operation::Restore => recovery::restore(&RealEnv,&path,&current,&new,replace)
                    .map(|result|{
                        let mut info = trf!("Keys restored · {n}. If you used the desktop keyring, link it again.",n = result.count);
                        if let Some(old) = result.previous {
                            info.push_str(&trf!("\n\nThe previous wallet is kept in {path}",path = old.display()));
                        }
                        info
                    }),
            },
            move |result| {
                let (title, body) = match result {
                    Ok(info) => (match op {
                        Operation::Export => tr("Copy saved"),
                        Operation::Verify => tr("Valid copy"),
                        Operation::Restore => tr("Wallet restored"),
                    },info),
                    Err(e) => (tr("The operation could not be completed"),format!("{e:#}")),
                };
                let dialog = adw::AlertDialog::new(Some(title),Some(&body));
                dialog.add_response("ok",tr("Close"));
                dialog.present(Some(&done.window));
                if let Some(refresh) = refresh.borrow().as_ref() {refresh();}
            },
        );
    };
    let title = title_for(op);
    match op {
        Operation::Export => prompt_fields(
            &ctx.window,
            title,
            tr(
                "Choose a recovery password other than the master key. You will need that password to restore the keys.",
            ),
            [
                Field::Password(tr("Current master key")),
                Field::NewPassword(tr("Recovery password")),
            ],
            tr("Create copy"),
            move |[a, b]| run(a, b),
        ),
        Operation::Verify => prompt_fields(
            &ctx.window,
            title,
            tr("Enter the recovery password to check all the keys of the copy."),
            [Field::Password(tr("Recovery password"))],
            tr("Check"),
            move |[a]| run(a, String::new()),
        ),
        Operation::Restore => prompt_fields(
            &ctx.window,
            title,
            if replace {
                tr(
                    "The current wallet will be replaced and its previous encrypted file kept. The data of the vaults is preserved. Choose a master key other than the recovery password.",
                )
            } else {
                tr(
                    "Enter the password of the copy and choose a different master key. The encrypted files of the vaults must be kept separately.",
                )
            },
            [
                Field::Password(tr("Recovery password")),
                Field::NewPassword(tr("New master key")),
            ],
            if replace {
                tr("Replace wallet")
            } else {
                tr("Restore")
            },
            move |[a, b]| run(a, b),
        ),
    }
}
