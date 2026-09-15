use std::collections::VecDeque;

use freja_domain::TransactionId;
use freja_policy::hook::{InteractiveDecision, InterceptRequest, RepeatRequest, RepeatResult};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tokio::sync::mpsc;

use super::{
    EVENT_POLL_INTERVAL, FocusPane, TuiError, TuiModel, TuiPage,
    editor::EditorMode,
    model::{EditorTarget, RepeatState},
};

const PAGE_SCROLL_ROWS: u16 = 10;

pub(super) fn handle_input(
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) -> Result<bool, TuiError> {
    if !event::poll(EVENT_POLL_INTERVAL).map_err(|source| TuiError::Io {
        operation: "input poll",
        source,
    })? {
        return Ok(false);
    }
    let input = event::read().map_err(|source| TuiError::Io {
        operation: "input read",
        source,
    })?;
    let Event::Key(key) = input else {
        return Ok(false);
    };
    if key.kind != KeyEventKind::Press {
        return Ok(false);
    }
    Ok(handle_key_with_repeat(key, model, pending, repeat_sender))
}

#[cfg(test)]
pub(super) fn handle_key(
    key: KeyEvent,
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
) -> bool {
    handle_key_with_repeat(key, model, pending, None)
}

#[allow(clippy::too_many_lines)]
pub(super) fn handle_key_with_repeat(
    key: KeyEvent,
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) -> bool {
    if key.kind != KeyEventKind::Press {
        return false;
    }
    if is_exit_key(key) {
        return true;
    }
    if model.editor.is_some() {
        handle_editor_key(key, model, pending, repeat_sender);
        return false;
    }
    if let Some(detail) = model.evidence_view.detail.as_mut() {
        match key.code {
            KeyCode::Enter | KeyCode::Char('q') => model.close_rule_detail(),
            KeyCode::Up | KeyCode::Char('k') => detail.scroll = detail.scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => detail.scroll = detail.scroll.saturating_add(1),
            KeyCode::PageUp => detail.scroll = detail.scroll.saturating_sub(PAGE_SCROLL_ROWS),
            KeyCode::PageDown => detail.scroll = detail.scroll.saturating_add(PAGE_SCROLL_ROWS),
            KeyCode::Home => detail.scroll = 0,
            _ => {}
        }
        return false;
    }
    if model.focus == FocusPane::Evidence && !key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('j') => {
                model.select_evaluation(true);
                return false;
            }
            KeyCode::Char('k') => {
                model.select_evaluation(false);
                return false;
            }
            KeyCode::Enter => {
                model.open_rule_detail();
                return false;
            }
            KeyCode::Char('z') => {
                model.expand_focused_pane();
                return false;
            }
            _ => {}
        }
    }
    model.clear_input_notice();
    if key.code == KeyCode::Char('q') && model.expanded_pane().is_some() {
        model.close_expanded_pane();
        return false;
    }
    if key.code == KeyCode::Char('q') && model.page == TuiPage::Repeat {
        model.leave_repeat();
        return false;
    }
    if model.expanded_pane().is_some() {
        match key.code {
            KeyCode::Char('R') if model.page == TuiPage::Traffic => {
                create_repeat_workspace(model, pending, repeat_sender);
            }
            KeyCode::Char('e') if model.page == TuiPage::Repeat => {
                open_repeat_editor(model, false);
            }
            KeyCode::Char('i') if model.page == TuiPage::Repeat => {
                open_repeat_editor(model, true);
            }
            KeyCode::Char('s') if model.page == TuiPage::Repeat => {
                send_repeat(model, repeat_sender);
            }
            KeyCode::Char('d') if model.page == TuiPage::Repeat => {
                if !model.delete_selected_repeat() {
                    model.set_input_notice(
                        "an in-flight repeat workspace cannot be deleted".to_owned(),
                    );
                }
            }
            KeyCode::Char('e') if model.selected_is_paused() => {
                open_request_editor(model, pending, false);
            }
            KeyCode::Char('i') if model.selected_is_paused() => {
                open_request_editor(model, pending, true);
            }
            _ => handle_expanded_key(key.code, model),
        }
        return false;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('h' | 'k') => model.focus_previous(),
            KeyCode::Char('j' | 'l') => model.focus_next(),
            _ => {}
        }
        return false;
    }
    match key.code {
        KeyCode::Char('1') => {
            model.show_traffic();
        }
        KeyCode::Char('2') => {
            model.show_diagnostics();
        }
        KeyCode::Char('3') => {
            model.show_repeat();
        }
        KeyCode::Char('R') if model.page == TuiPage::Traffic => {
            create_repeat_workspace(model, pending, repeat_sender);
        }
        KeyCode::Char('v') => {
            model.cycle_layout();
        }
        KeyCode::Char('m') => {
            model.cycle_display_mode();
        }
        KeyCode::Char('h') => {
            model.select_request_side();
        }
        KeyCode::Char('l') => {
            model.select_response_side();
        }
        KeyCode::Tab => {
            model.cycle_focus();
        }
        KeyCode::Up | KeyCode::Char('k')
            if matches!(model.focus, FocusPane::Flows | FocusPane::RepeatWorkspaces) =>
        {
            model.select_previous();
        }
        KeyCode::Down | KeyCode::Char('j')
            if matches!(model.focus, FocusPane::Flows | FocusPane::RepeatWorkspaces) =>
        {
            model.select_next();
        }
        KeyCode::Up | KeyCode::Char('k') => {
            model.scroll_up(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            model.scroll_down(1);
        }
        KeyCode::PageUp => {
            model.scroll_up(PAGE_SCROLL_ROWS);
        }
        KeyCode::PageDown => {
            model.scroll_down(PAGE_SCROLL_ROWS);
        }
        KeyCode::Char('c') if model.page != TuiPage::Repeat => {
            respond_selected(model, pending, InteractiveDecision::Continue);
        }
        KeyCode::Char('r') if model.page != TuiPage::Repeat => {
            respond_selected(model, pending, InteractiveDecision::Reject);
        }
        KeyCode::Char('x') if model.page != TuiPage::Repeat => {
            respond_selected(model, pending, InteractiveDecision::CancelModification);
        }
        KeyCode::Char('s') if model.page == TuiPage::Repeat => {
            send_repeat(model, repeat_sender);
        }
        KeyCode::Char('d') if model.page == TuiPage::Repeat => {
            if !model.delete_selected_repeat() {
                model
                    .set_input_notice("an in-flight repeat workspace cannot be deleted".to_owned());
            }
        }
        KeyCode::Char('e') if model.page == TuiPage::Repeat => {
            open_repeat_editor(model, false);
        }
        KeyCode::Char('i') if model.page == TuiPage::Repeat => {
            open_repeat_editor(model, true);
        }
        KeyCode::Char('e') if model.selected_is_paused() => {
            open_request_editor(model, pending, false);
        }
        KeyCode::Char('i') if model.selected_is_paused() => {
            open_request_editor(model, pending, true);
        }
        KeyCode::Enter => {
            model.expand_focused_pane();
        }
        _ => {}
    }
    false
}

fn handle_expanded_key(key: KeyCode, model: &mut TuiModel) {
    match key {
        KeyCode::Up | KeyCode::Char('k')
            if matches!(model.focus, FocusPane::Flows | FocusPane::RepeatWorkspaces) =>
        {
            model.select_previous();
        }
        KeyCode::Down | KeyCode::Char('j')
            if matches!(model.focus, FocusPane::Flows | FocusPane::RepeatWorkspaces) =>
        {
            model.select_next();
        }
        KeyCode::Up | KeyCode::Char('k') => model.scroll_up(1),
        KeyCode::Down | KeyCode::Char('j') => model.scroll_down(1),
        KeyCode::PageUp => model.scroll_up(PAGE_SCROLL_ROWS),
        KeyCode::PageDown => model.scroll_down(PAGE_SCROLL_ROWS),
        KeyCode::Char('h') => model.select_request_side(),
        KeyCode::Char('l') => model.select_response_side(),
        KeyCode::Char('m') => model.cycle_display_mode(),
        _ => {}
    }
}

fn is_exit_key(key: KeyEvent) -> bool {
    key.code == KeyCode::Char('Q')
        || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
}

fn handle_editor_key(
    key: KeyEvent,
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) {
    if key.code == KeyCode::Char('s') && key.modifiers.contains(KeyModifiers::CONTROL) {
        submit_editor(model, pending, repeat_sender);
        return;
    }
    let Some(mode) = model.editor().map(super::editor::RequestEditor::mode) else {
        return;
    };
    match mode {
        EditorMode::Normal => handle_editor_normal_key(key, model, pending, repeat_sender),
        EditorMode::Insert => handle_editor_insert_key(key, model),
    }
}

fn handle_editor_normal_key(
    key: KeyEvent,
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) {
    match key.code {
        KeyCode::Char('q') => {
            model.editor = None;
        }
        KeyCode::Char('s') => submit_editor(model, pending, repeat_sender),
        KeyCode::Char('i') => {
            if let Some(editor) = model.editor_mut() {
                editor.enter_insert_mode();
            }
        }
        KeyCode::Char('h') | KeyCode::Left => {
            with_editor(model, super::editor::RequestEditor::move_left);
        }
        KeyCode::Char('j') | KeyCode::Down => {
            with_editor(model, super::editor::RequestEditor::move_down);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            with_editor(model, super::editor::RequestEditor::move_up);
        }
        KeyCode::Char('l') | KeyCode::Right => {
            with_editor(model, super::editor::RequestEditor::move_right);
        }
        KeyCode::Char('0') | KeyCode::Home => {
            with_editor(model, super::editor::RequestEditor::move_home);
        }
        KeyCode::Char('$') | KeyCode::End => {
            with_editor(model, super::editor::RequestEditor::move_end);
        }
        _ => {}
    }
}

fn handle_editor_insert_key(key: KeyEvent, model: &mut TuiModel) {
    let Some(editor) = model.editor_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc => editor.enter_normal_mode(),
        KeyCode::Enter => editor.insert_newline(),
        KeyCode::Tab => editor.insert_tab(),
        KeyCode::Backspace => editor.backspace(),
        KeyCode::Delete => editor.delete(),
        KeyCode::Left => editor.move_left(),
        KeyCode::Right => editor.move_right(),
        KeyCode::Up => editor.move_up(),
        KeyCode::Down => editor.move_down(),
        KeyCode::Home => editor.move_home(),
        KeyCode::End => editor.move_end(),
        KeyCode::Char(character)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            editor.insert_character(character);
        }
        _ => {}
    }
}

fn with_editor(model: &mut TuiModel, action: impl FnOnce(&mut super::editor::RequestEditor)) {
    if let Some(editor) = model.editor_mut() {
        action(editor);
    }
}

fn open_request_editor(
    model: &mut TuiModel,
    pending: &VecDeque<InterceptRequest>,
    insert_mode: bool,
) {
    let Some(transaction_id) = model.selected_transaction_id() else {
        return;
    };
    let Some(request) = pending
        .iter()
        .find(|request| request.context.transaction_id == transaction_id)
    else {
        return;
    };
    match model.open_request_editor(request) {
        Ok(()) if insert_mode => {
            if let Some(editor) = model.editor_mut() {
                editor.enter_insert_mode();
            }
        }
        Ok(()) => {}
        Err(error) => model.set_input_notice(format!("request editor unavailable: {error}")),
    }
}

fn submit_editor(
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) {
    let submission = match model.editor().map(super::editor::RequestEditor::submission) {
        Some(Ok(submission)) => submission,
        Some(Err(error)) => {
            if let Some(editor) = model.editor_mut() {
                editor.set_error(&error);
            }
            return;
        }
        None => return,
    };
    match model.editor_target() {
        Some(EditorTarget::Interactive(transaction_id)) => {
            if respond_to_transaction(pending, transaction_id, submission.decision) {
                model.apply_edited_request(transaction_id, submission.headers, submission.body);
            } else {
                model.set_input_notice("edited request expired; changes were not sent".to_owned());
            }
        }
        Some(EditorTarget::Repeat(source_transaction_id)) => {
            model.apply_repeat_edit(
                source_transaction_id,
                submission.header_map,
                submission.body,
            );
            send_repeat(model, repeat_sender);
        }
        None => {}
    }
    model.editor = None;
}

fn create_repeat_workspace(
    model: &mut TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    repeat_sender: Option<&mpsc::Sender<RepeatRequest>>,
) {
    if repeat_sender.is_none() {
        model.set_input_notice("repeat executor is unavailable".to_owned());
        return;
    }
    let Some(transaction_id) = model.selected_transaction_id() else {
        return;
    };
    let Some(index) = pending
        .iter()
        .position(|request| request.context.transaction_id == transaction_id)
    else {
        model.set_input_notice("only a currently paused request can enter repeat mode".to_owned());
        return;
    };
    if !model.create_repeat_workspace(&pending[index]) {
        return;
    }
    let Some(request) = pending.remove(index) else {
        return;
    };
    if request
        .response
        .send(InteractiveDecision::Continue)
        .is_err()
    {
        model.set_input_notice(
            "original request expired; repeat workspace remains available".to_owned(),
        );
    }
}

fn open_repeat_editor(model: &mut TuiModel, insert_mode: bool) {
    match model.open_repeat_editor() {
        Ok(()) if insert_mode => {
            if let Some(editor) = model.editor_mut() {
                editor.enter_insert_mode();
            }
        }
        Ok(()) => {}
        Err(error) => model.set_input_notice(format!("request editor unavailable: {error}")),
    }
}

fn send_repeat(model: &mut TuiModel, sender: Option<&mpsc::Sender<RepeatRequest>>) {
    let Some(sender) = sender else {
        model.set_input_notice("repeat executor is unavailable".to_owned());
        return;
    };
    let Some(request) = model.selected_repeat_request() else {
        model.set_input_notice("repeat workspace is already in flight or unavailable".to_owned());
        return;
    };
    match sender.try_send(request) {
        Ok(()) => model.mark_selected_repeat_in_flight(),
        Err(mpsc::error::TrySendError::Full(_)) => {
            model.set_input_notice("repeat request queue is full".to_owned());
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            model.set_input_notice("repeat executor is closed".to_owned());
        }
    }
}

fn respond_selected(
    model: &TuiModel,
    pending: &mut VecDeque<InterceptRequest>,
    decision: InteractiveDecision,
) -> bool {
    let Some(transaction_id) = model.selected_transaction_id() else {
        return false;
    };
    respond_to_transaction(pending, transaction_id, decision)
}

fn respond_to_transaction(
    pending: &mut VecDeque<InterceptRequest>,
    transaction_id: TransactionId,
    decision: InteractiveDecision,
) -> bool {
    let Some(index) = pending
        .iter()
        .position(|request| request.context.transaction_id == transaction_id)
    else {
        return false;
    };
    if let Some(request) = pending.remove(index) {
        return request.response.send(decision).is_ok();
    }
    false
}

pub(super) fn drain_intercepts(
    receiver: &mut Option<mpsc::Receiver<InterceptRequest>>,
    pending: &mut VecDeque<InterceptRequest>,
    model: &mut TuiModel,
) {
    // Timeout/cancellation releases the broker permit and closes its receiver.
    // Reclaim the corresponding snapshot even after the producer disconnects.
    pending.retain(|request| !request.response.is_closed());
    let Some(active) = receiver.as_mut() else {
        return;
    };
    let mut disconnected = false;
    // Limit each drain so producers cannot starve terminal input or cleanup.
    for _ in 0..active.max_capacity() {
        match active.try_recv() {
            Ok(request) => {
                if request.response.is_closed() {
                    continue;
                }
                model.apply_intercept_request(&request);
                pending.push_back(request);
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                disconnected = true;
                break;
            }
        }
    }
    if disconnected {
        *receiver = None;
    }
}

pub(super) fn drain_repeat_results(
    receiver: &mut Option<mpsc::Receiver<RepeatResult>>,
    model: &mut TuiModel,
) {
    let Some(active) = receiver.as_mut() else {
        return;
    };
    let mut disconnected = false;
    loop {
        match active.try_recv() {
            Ok(result) => model.apply_repeat_result(result),
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                disconnected = true;
                break;
            }
        }
    }
    if disconnected {
        *receiver = None;
    }
}

pub(super) fn paused_transactions(pending: &VecDeque<InterceptRequest>) -> Vec<TransactionId> {
    pending
        .iter()
        .map(|request| request.context.transaction_id)
        .collect()
}

pub(super) fn editor_status(model: &TuiModel, pending: &VecDeque<InterceptRequest>) -> String {
    if let Some(editor) = model.editor() {
        return editor.status().to_owned();
    }
    if let Some(notice) = model.input_notice.as_ref() {
        return notice.clone();
    }
    if model.page == TuiPage::Repeat {
        return model.selected_repeat_workspace().map_or_else(
            || "no repeat workspaces".to_owned(),
            |workspace| {
                match workspace.state {
                    RepeatState::InFlight => "repeat request in flight",
                    RepeatState::Completed(_) => "repeat result ready",
                    RepeatState::Ready => "repeat draft ready",
                }
                .to_owned()
            },
        );
    }
    model.selected_transaction_id().map_or_else(
        || "idle".to_owned(),
        |transaction_id| {
            pending
                .iter()
                .find(|request| request.context.transaction_id == transaction_id)
                .map_or_else(
                    || "idle".to_owned(),
                    |_| format!("HTTP request {transaction_id}"),
                )
        },
    )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use freja_domain::{SessionId, TransactionId};
    use freja_policy::hook::{
        HttpRequestSnapshot, InteractiveDecision, InterceptContext, InterceptRequest,
        RepeatFailureCategory, RepeatOutcome, RepeatResult, WireBody,
    };
    use http::{HeaderMap, Method, Uri, Version};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tokio::sync::oneshot;

    use super::{handle_key, handle_key_with_repeat};
    use crate::tui::{
        DetailLayout, FocusPane, SelectedSide, TuiModel, TuiPage, editor::EditorMode,
    };

    #[test]
    fn navigation_expansion_and_exit_keys_do_not_conflict() {
        let mut model = TuiModel::default();
        let mut pending = VecDeque::new();

        assert!(!handle_key(
            key(KeyCode::Char('j'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::Detail);

        assert!(!handle_key(
            key(KeyCode::Enter, KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.expanded_pane(), Some(FocusPane::Detail));

        assert!(!handle_key(
            key(KeyCode::Char('j'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.detail_scroll, 1);

        assert!(!handle_key(
            key(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.expanded_pane(), None);
        assert!(!handle_key(
            key(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert!(handle_key(
            key(KeyCode::Char('Q'), KeyModifiers::SHIFT),
            &mut model,
            &mut pending,
        ));
        assert!(handle_key(
            key(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
    }

    #[test]
    fn control_hjkl_cycle_pane_focus_without_changing_plain_keys() {
        let mut model = TuiModel::default();
        let mut pending = VecDeque::new();

        for (key_code, expected) in [
            (KeyCode::Char('l'), FocusPane::Detail),
            (KeyCode::Char('h'), FocusPane::Flows),
            (KeyCode::Char('j'), FocusPane::Detail),
            (KeyCode::Char('k'), FocusPane::Flows),
        ] {
            assert!(!handle_key(
                key(key_code, KeyModifiers::CONTROL),
                &mut model,
                &mut pending,
            ));
            assert_eq!(model.focus, expected);
        }

        assert!(!handle_key(
            key(KeyCode::Char('l'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::Flows);
        assert_eq!(model.selected_side, SelectedSide::Response);
    }

    #[test]
    fn repeat_navigation_focuses_and_scrolls_latest_result() {
        let mut model = TuiModel::default();
        let mut pending = VecDeque::new();
        model.show_repeat();

        assert!(!handle_key(
            key(KeyCode::Char('j'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::RepeatDetail);
        assert_eq!(model.selected_side, SelectedSide::Request);

        assert!(!handle_key(
            key(KeyCode::Char('j'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::RepeatDetail);
        assert_eq!(model.selected_side, SelectedSide::Response);

        assert!(!handle_key(
            key(KeyCode::Char('j'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.detail_scroll, 1);

        assert!(!handle_key(
            key(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::RepeatDetail);
        assert_eq!(model.selected_side, SelectedSide::Request);
        assert_eq!(model.detail_scroll, 0);

        assert!(!handle_key(
            key(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        ));
        assert_eq!(model.focus, FocusPane::RepeatWorkspaces);
    }

    #[test]
    fn layout_cycles_split_request_and_response() {
        let mut model = TuiModel::default();
        let mut pending = VecDeque::new();

        for expected in [
            DetailLayout::Request,
            DetailLayout::Response,
            DetailLayout::Split,
        ] {
            assert!(!handle_key(
                key(KeyCode::Char('v'), KeyModifiers::NONE),
                &mut model,
                &mut pending,
            ));
            assert_eq!(model.layout, expected);
        }
    }

    #[test]
    fn insert_mode_keeps_enter_for_newlines_and_normal_mode_submits() {
        let (mut model, mut pending, mut response) = paused_request();
        assert!(!handle_key(
            key(KeyCode::Char('i'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        let lines_before = model.editor().unwrap().document().matches('\n').count();
        assert!(!handle_key(
            key(KeyCode::Enter, KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert_eq!(
            model.editor().unwrap().document().matches('\n').count(),
            lines_before + 1
        );

        assert!(!handle_key(
            key(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert!(model.editor.is_some());
        assert!(!handle_key(
            key(KeyCode::Esc, KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert!(!handle_key(
            key(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        assert!(model.editor.is_none());
        assert!(response.try_recv().is_err());
    }

    #[test]
    fn insert_mode_resolves_jj_and_preserves_a_mismatched_prefix() {
        let (mut model, mut pending, mut response) = paused_request();
        assert!(!handle_key(
            key(KeyCode::Char('i'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        ));
        let before = model.editor().unwrap().document();

        for character in ['j', 'j'] {
            assert!(!handle_key(
                key(KeyCode::Char(character), KeyModifiers::NONE),
                &mut model,
                &mut pending,
            ));
        }

        {
            let editor = model.editor().unwrap();
            assert_eq!(editor.mode(), EditorMode::Normal);
            assert_eq!(editor.document(), before);
            assert!(editor.status().starts_with("NORMAL"));
        }

        for character in ['i', 'j', 'x'] {
            assert!(!handle_key(
                key(KeyCode::Char(character), KeyModifiers::NONE),
                &mut model,
                &mut pending,
            ));
        }

        let editor = model.editor().unwrap();
        assert_eq!(editor.mode(), EditorMode::Insert);
        assert_eq!(editor.document(), before.replacen("old", "jxold", 1));
        assert!(response.try_recv().is_err());
    }

    #[test]
    fn unchanged_editor_document_resumes_with_continue() {
        let (mut model, mut pending, mut response) = paused_request();
        handle_key(
            key(KeyCode::Char('e'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        );
        handle_key(
            key(KeyCode::Char('s'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        );

        assert!(model.editor.is_none());
        assert!(pending.is_empty());
        assert_eq!(response.try_recv().unwrap(), InteractiveDecision::Continue);
    }

    #[test]
    fn editor_submission_stays_with_its_transaction_when_another_request_arrives() {
        let (mut model, mut pending, mut original_response) = paused_request();
        let original_id = pending[0].context.transaction_id;
        for character in ['i', 'X'] {
            handle_key(
                key(KeyCode::Char(character), KeyModifiers::NONE),
                &mut model,
                &mut pending,
            );
        }
        let (_, mut incoming, mut incoming_response) = paused_request();
        let incoming_request = incoming.pop_front().unwrap();
        let incoming_id = incoming_request.context.transaction_id;
        model.apply_intercept_request(&incoming_request);
        pending.push_back(incoming_request);
        assert_eq!(model.selected_transaction_id(), Some(incoming_id));

        handle_key(
            key(KeyCode::Char('s'), KeyModifiers::CONTROL),
            &mut model,
            &mut pending,
        );

        assert!(matches!(
            original_response.try_recv(),
            Ok(InteractiveDecision::ModifyRequest(_))
        ));
        assert!(matches!(
            incoming_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].context.transaction_id, incoming_id);
        let original_row = model
            .rows()
            .iter()
            .find(|row| row.transaction_id == Some(original_id))
            .unwrap();
        let incoming_row = model
            .rows()
            .iter()
            .find(|row| row.transaction_id == Some(incoming_id))
            .unwrap();
        assert_eq!(original_row.request.body, b"Xold");
        assert_eq!(incoming_row.request.body, b"old");
    }

    #[test]
    fn expired_editor_submission_does_not_resume_a_new_request() {
        let (mut model, mut pending, original_response) = paused_request();
        handle_key(
            key(KeyCode::Char('e'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        );
        drop(original_response);
        let (_, mut incoming, mut incoming_response) = paused_request();
        let incoming_request = incoming.pop_front().unwrap();
        model.apply_intercept_request(&incoming_request);
        pending.push_back(incoming_request);

        handle_key(
            key(KeyCode::Char('s'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
        );

        assert!(matches!(
            incoming_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(model.editor.is_none());
        assert!(
            model
                .input_notice
                .as_ref()
                .is_some_and(|notice| notice.contains("expired"))
        );
    }

    #[test]
    fn draining_intercepts_reclaims_expired_requests_even_without_a_receiver() {
        let (mut model, mut pending, response) = paused_request();
        drop(response);
        super::drain_intercepts(&mut None, &mut pending, &mut model);
        assert!(pending.is_empty());
    }

    #[test]
    fn draining_intercepts_skips_requests_that_expired_in_the_channel() {
        let (mut model, mut pending, live_response) = paused_request();
        let live_id = pending[0].context.transaction_id;
        let (_, mut expired, response) = paused_request();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        sender.try_send(expired.pop_front().unwrap()).unwrap();
        drop(response);
        super::drain_intercepts(&mut Some(receiver), &mut pending, &mut model);
        assert_eq!(pending.len(), 1);
        assert_eq!(model.selected_transaction_id(), Some(live_id));
        assert_eq!(model.rows().len(), 1);
        drop(live_response);
    }

    #[test]
    fn repeat_mode_resumes_original_and_retains_latest_result() {
        let (mut model, mut pending, mut original_response) = paused_request();
        let (repeat_sender, mut repeat_receiver) = tokio::sync::mpsc::channel(2);

        assert!(!handle_key_with_repeat(
            key(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &mut model,
            &mut pending,
            Some(&repeat_sender),
        ));
        assert_eq!(model.page, TuiPage::Repeat);
        assert_eq!(model.repeat_workspaces.len(), 1);
        assert!(pending.is_empty());
        assert_eq!(
            original_response.try_recv().unwrap(),
            InteractiveDecision::Continue
        );
        assert!(repeat_receiver.try_recv().is_err());

        handle_key_with_repeat(
            key(KeyCode::Char('s'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
            Some(&repeat_sender),
        );
        let command = repeat_receiver.try_recv().unwrap();
        assert_eq!(
            command.request.uri,
            Uri::from_static("http://example.test/submit")
        );
        assert!(matches!(
            model.repeat_workspaces[0].state,
            super::RepeatState::InFlight
        ));
        let latest_transaction = TransactionId::new();
        model.apply_repeat_result(RepeatResult {
            source_transaction_id: command.source.transaction_id,
            session_id: SessionId::new(),
            transaction_id: latest_transaction,
            outcome: RepeatOutcome::Failed(RepeatFailureCategory::Connect),
        });
        assert!(matches!(
            &model.repeat_workspaces[0].state,
            super::RepeatState::Completed(result) if result.transaction_id == latest_transaction
        ));

        handle_key_with_repeat(
            key(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut model,
            &mut pending,
            Some(&repeat_sender),
        );
        assert_eq!(model.page, TuiPage::Traffic);
        assert_eq!(model.repeat_workspaces.len(), 1);
    }

    fn paused_request() -> (
        TuiModel,
        VecDeque<InterceptRequest>,
        oneshot::Receiver<InteractiveDecision>,
    ) {
        let (sender, receiver) = oneshot::channel();
        let request = InterceptRequest {
            context: InterceptContext {
                session_id: SessionId::new(),
                transaction_id: TransactionId::new(),
                source_ip: "127.0.0.1".parse().unwrap(),
            },
            request: HttpRequestSnapshot {
                method: Method::POST,
                uri: Uri::from_static("http://example.test/submit"),
                version: Version::HTTP_11,
                headers: HeaderMap::new(),
                body: WireBody::new("old"),
                maximum_head_bytes: 4 * 1_024,
                maximum_body_bytes: 4 * 1_024,
            },
            response: sender,
        };
        let mut model = TuiModel::default();
        model.apply_intercept_request(&request);
        let mut pending = VecDeque::new();
        pending.push_back(request);
        (model, pending, receiver)
    }

    fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, modifiers)
    }
}
