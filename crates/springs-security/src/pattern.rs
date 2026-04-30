#[derive(Debug, Clone)]
pub struct AntPathMatcher {
    segments: Vec<Segment>,
    trailing_double_star: bool,
}

#[derive(Debug, Clone)]
enum Segment {
    Literal(String),
    SingleStar,
    DoubleStar,
}

impl AntPathMatcher {
    pub fn new(pattern: &str) -> Self {
        let trimmed = pattern.trim_start_matches('/');
        let parts: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        };
        let mut segments = Vec::with_capacity(parts.len());
        let mut trailing_double_star = false;
        for (idx, part) in parts.iter().enumerate() {
            if *part == "**" {
                if idx == parts.len() - 1 {
                    trailing_double_star = true;
                } else {
                    segments.push(Segment::DoubleStar);
                }
            } else if *part == "*" {
                segments.push(Segment::SingleStar);
            } else {
                segments.push(Segment::Literal((*part).to_string()));
            }
        }
        Self {
            segments,
            trailing_double_star,
        }
    }

    pub fn matches(&self, path: &str) -> bool {
        let trimmed = path.trim_start_matches('/');
        let parts: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        };
        match_segments(&self.segments, &parts, self.trailing_double_star)
    }
}

fn match_segments(segments: &[Segment], path: &[&str], trailing_double_star: bool) -> bool {
    if segments.is_empty() {
        return trailing_double_star || path.is_empty();
    }
    match &segments[0] {
        Segment::DoubleStar => {
            for skip in 0..=path.len() {
                if match_segments(&segments[1..], &path[skip..], trailing_double_star) {
                    return true;
                }
            }
            false
        }
        Segment::SingleStar => {
            if path.is_empty() {
                false
            } else {
                match_segments(&segments[1..], &path[1..], trailing_double_star)
            }
        }
        Segment::Literal(s) => {
            if path.is_empty() {
                return false;
            }
            if path[0] != s.as_str() {
                return false;
            }
            match_segments(&segments[1..], &path[1..], trailing_double_star)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact() {
        let m = AntPathMatcher::new("/api/me");
        assert!(m.matches("/api/me"));
        assert!(!m.matches("/api/me/extra"));
        assert!(!m.matches("/api/other"));
    }

    #[test]
    fn matches_double_star_suffix() {
        let m = AntPathMatcher::new("/api/admin/**");
        assert!(m.matches("/api/admin"));
        assert!(m.matches("/api/admin/x"));
        assert!(m.matches("/api/admin/x/y/z"));
        assert!(!m.matches("/api/public"));
    }

    #[test]
    fn matches_single_star() {
        let m = AntPathMatcher::new("/api/*/profile");
        assert!(m.matches("/api/alice/profile"));
        assert!(!m.matches("/api/alice/extra/profile"));
    }

    #[test]
    fn matches_root_double_star() {
        let m = AntPathMatcher::new("/**");
        assert!(m.matches("/"));
        assert!(m.matches("/anything"));
        assert!(m.matches("/anything/deep/nested"));
    }
}
