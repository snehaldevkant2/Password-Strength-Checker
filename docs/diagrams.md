# Password Strength Checker Diagrams

## System Architecture

```mermaid
flowchart LR
    User --> Browser[HTML, CSS, JavaScript]
    Browser --> Flask[Flask Application]
    Flask --> Analyzer[Password Analysis Module]
    Flask --> SQLite[(SQLite Database)]
    Browser --> LocalStorage[(Browser Local Storage)]
```

## Password Analysis Workflow

```mermaid
flowchart TD
    Start[User enters password] --> Validate{Length 12 to 25?}
    Validate -->|No| Warning[Display error or warning]
    Validate -->|Yes| Hash[Create browser SHA-256 hash]
    Hash --> Reuse{Matches last three?}
    Reuse -->|Yes| ReuseError[Block password reuse]
    Reuse -->|No| Analyze[Analyze length, characters, patterns]
    Analyze --> Result[Display strength and suggestions]
    Result --> Save[Save anonymous metadata to SQLite]
```

## Database Relationship

```mermaid
erDiagram
    ANALYSIS_HISTORY {
        integer id PK
        varchar session_id
        integer password_length
        varchar strength_level
        datetime created_at
    }

    APPLICATION_SETTINGS {
        integer id PK
        varchar session_id UK
        varchar theme
        boolean show_suggestions
        boolean enable_password_generator
        datetime updated_at
    }

    ANALYSIS_HISTORY }o--|| APPLICATION_SETTINGS : "uses session identifier"
```

## Page Navigation

```mermaid
flowchart TD
    Home --> Checker
    Home --> About
    Home --> History
    Home --> Settings
    Checker --> Home
    Checker --> History
    Checker --> Settings
    Checker --> About
    History --> Home
    Settings --> Home
    About --> Home
```
