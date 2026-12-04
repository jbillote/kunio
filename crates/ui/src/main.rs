use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::IndexPath;
use gpui_kit::component::select::{Select, SelectState};
use gpui_kit::*;

struct Kunio {
    connection: Entity<SelectState<Vec<&'static str>>>,
}

impl Kunio {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let connection = cx.new(|cx| {
            SelectState::new(
                vec!["VPN Gate", "Direct"],
                Some(IndexPath::default()),
                window,
                cx,
            )
        });

        Self { connection }
    }
}

impl Render for Kunio {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .items_center()
            .justify_center()
            .gap_2()
            .child("VPN Connection")
            .child(
                // Select's root element is `size_full`, so give it a sized
                // wrapper; otherwise it fills the column's full height.
                div()
                    .w(px(240.))
                    .child(Select::new(&self.connection))
            )
            .child("DMM")
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("login")
                            .primary()
                            .label("Login")
                    )
                    .child(
                        Button::new("browser")
                            .primary()
                            .label("Browser")
                    )
            )
            .child(
                Button::new("start")
                    .primary()
                    .label("Start Game")
            )
    }
}

fn main() {
    application()
        .with_assets(assets::Assets)
        .run(|cx| {
            init(cx);

            let bounds = Bounds::centered(None, size(px(420.), px(860.)), cx);
            
            open_window(WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            }, cx, |window, cx| {
                window.set_window_title("Kunio");
                cx.new(|cx| Kunio::new(window, cx))
            })
            .expect("Failed to open window");
        })
}
