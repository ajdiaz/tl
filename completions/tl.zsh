#compdef tl
# zsh completion for tl
_tl() {
    local -a commands
    commands=(
        'create:Create a user timeline repository'
        'crypto:Generate or inspect keys for a repository'
        'discover:Walk the follow graph and list candidate repositories'
        'follow:Follow another user timeline'
        'git:Run raw git commands in the repository timeline'
        'info:Show details about a repository timeline'
        'list:List posts from a repository timeline'
        'message:Send an encrypted direct message to a followed user'
        'post:Publish a new post on your timeline'
        'reply:Reply to a post shown in the timeline'
        'repost:Share a post on your own timeline'
        'reset:Discard dirty files in a repository timeline'
        'search:Find posts matching a glob or regular expression'
        'show:Show the details of a single post'
        'sync:Update your local timeline with new messages'
        'verify:Verify the signature of a post'
    )

    _arguments -C \
        '--config[Override the configuration file path]:file:_files' \
        '--data[Override the data root directory]:dir:_directories' \
        '--repo[Repository to operate on]:repo:' \
        '--no-color[Never emit ANSI color codes]' \
        '--force-color[Always emit ANSI color codes]' \
        '--help[Print help information]' \
        '--version[Print version information]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case $state in
        cmd)
            _describe 'command' commands
            ;;
        args)
            case $words[1] in
                create)
                    _arguments \
                        '--pull-url[URL used to pull the timeline]:url:' \
                        '--push-url[URL used to push the timeline]:url:' \
                        '--help[Print help information]'
                    ;;
                crypto)
                    _arguments \
                        '--pqp[Use the post-quantum pqp key format]' \
                        '--gpg[Use the classic OpenPGP gpg key format]' \
                        '--generate[Generate a new keypair and publish the public key]' \
                        '--help[Print help information]'
                    ;;
                discover)
                    _arguments \
                        '--depth[Maximum distance (follow level) to traverse]:N:' \
                        '--limit[Maximum number of repositories to print]:N:' \
                        '--help[Print help information]'
                    ;;
                follow)
                    _arguments \
                        '--alias[Optional local alias for the followed user]:alias:' \
                        '--help[Print help information]' \
                        '1:url:'
                    ;;
                git)
                    _arguments \
                        '--help[Print help information]' \
                        '*:args:'
                    ;;
                list)
                    _arguments \
                        '--limit[Show at most N posts]:N:' \
'--no-follow[Exclude the followed timelines and the local follow commits]' \
                        '--reverse[Print newest posts first (the default is oldest first)]' \
                        '--date-format[strftime-style format for post dates]:format:' \
                        '--show-orphans[Keep replies whose original message is missing]' \
                        '--format[Output format]:format:(table json)' \
                        '--fields[Comma-separated columns for the table]:fields:' \
                        '--kind-post-char[Character used to render posts in the table]:char:' \
                        '--kind-follow-char[Character used to render follows in the table]:char:' \
                        '--kind-reply-char[Character used to render replies in the table]:char:' \
                        '--kind-repost-char[Character used to render reposts in the table]:char:' \
                        '--kind-message-char[Character used to render direct messages in the table]:char:' \
                        '--kind-key-char[Character used to render published-key commits in the table]:char:' \
                        '--kind-signed-char[Character used to render signed messages in the table]:char:' \
                        '--kind-invalid-signed-char[Character used to render signed messages with an invalid signature]:char:' \
                        '--user-char[Character prefixed to the user name/id in the user column]:char:' \
                        '--reply-indent[Spaces to indent each reply nesting level]:N:' \
                        '--no-new-posts-line[Do not draw the line separating new posts from already-seen ones]' \
                        '--color-id[Color of the id column]:spec:' \
                        '--color-date[Color of the date column]:spec:' \
                        '--color-user[Color of the user column]:spec:' \
                        '--color-kind[Color of the kind column]:spec:' \
                        '--color-kind-char[Color of the kind_char column]:spec:' \
                        '--color-message[Color of the message column]:spec:' \
                        '--color-account[Color of the account column]:spec:' \
                        '--color-commit[Color of the commit column]:spec:' \
                        '--color-repo[Color of the repo column]:spec:' \
                        '--color-message-id[Color of the message_id column]:spec:' \
                        '--color-parent[Color of the parent column]:spec:' \
                        '--color-signed-char[Color of the signed kind character]:spec:' \
                        '--color-message-url[Color used to highlight URLs in the message column]:spec:' \
                        '--regex-message-url[Regex used to match URLs in the message column]:re:' \
                        '--color-mention[Color used to highlight user mentions in the message column]:spec:' \
                        '--regex-mention[Regex used to match user mentions in the message column]:re:' \
                        '--help[Print help information]'
                    ;;
                post)
                    _arguments \
                        '--attach[File to attach to the post]:file:_files' \
                        '--sign[Sign the post]' \
                        '--signer[Key ID to sign with]:key:' \
                        '--sign-tool[Signing tool]:tool:(pqp gpg)' \
                        '--regex-mention[Regex used to match user mentions in the message]:re:' \
                        '--help[Print help information]' \
                        '1:message:'
                    ;;
                reply)
                    _arguments \
                        '--attach[File to attach to the reply]:file:_files' \
                        '--sign[Sign the reply]' \
                        '--signer[Key ID to sign with]:key:' \
                        '--sign-tool[Signing tool]:tool:(pqp gpg)' \
                        '--help[Print help information]' \
                        '1:id:' \
                        '2:message:'
                    ;;
                repost)
                    _arguments \
                        '--sign[Sign the repost]' \
                        '--signer[Key ID to sign with]:key:' \
                        '--sign-tool[Signing tool]:tool:(pqp gpg)' \
                        '--help[Print help information]' \
                        '1:id:'
                    ;;
                message)
                    _arguments \
                        '--attach[File to attach to the message]:file:_files' \
                        '--help[Print help information]' \
                        '1:user:' \
                        '2:text:'
                    ;;
                verify)
                    _arguments \
                        '--help[Print help information]' \
                        '1:id:'
                    ;;
                reset)
                    _arguments \
                        '--help[Print help information]'
                    ;;
                search)
                    _arguments \
                        '--regex[Treat the pattern as a regular expression instead of a glob]' \
                        '--help[Print help information]' \
                        '1:pattern:'
                    ;;
                show)
                    _arguments \
                        '--help[Print help information]' \
                        '1:id:'
                    ;;
                sync)
                    _arguments \
                        '--help[Print help information]'
                    ;;
            esac
            ;;
    esac
}

_tl "$@"
