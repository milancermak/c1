fn main() {
    let result = contract::build_rust(std::path::Path::new("../app.contract"));
    if let Err(err) = result {
        panic!("failed to generate Contract shapes: {err}");
    }
}
