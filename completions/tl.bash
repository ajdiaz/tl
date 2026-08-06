# bash completion for tl
_tl() {
    local cur prev commands global_opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    commands="create crypto discover follow git info list message post reply repost reset search show sync verify"
    global_opts="--config --data --repo --no-color --force-color --help --version"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${commands} ${global_opts}" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        --config|--data|--repo)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
    esac

    case "${COMP_WORDS[1]}" in
        create)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--pull-url --push-url --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        crypto)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--pqp --gpg --generate --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        discover)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--depth --limit --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        follow)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--alias --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        git)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        list)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--limit --no-follow --reverse --date-format --show-orphans --format --fields --kind-post-char --kind-follow-char --kind-reply-char --kind-repost-char --kind-message-char --kind-key-char --kind-signed-char --kind-invalid-signed-char --user-char --reply-indent --no-new-posts-line --color-id --color-date --color-user --color-kind --color-kind-char --color-message --color-account --color-commit --color-repo --color-message-id --color-parent --color-signed-char --color-message-url --regex-message-url --color-mention --regex-mention --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        message)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--attach --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        post)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--attach --sign --signer --sign-tool --regex-mention --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        reply)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--attach --sign --signer --sign-tool --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        repost)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--sign --signer --sign-tool --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        verify)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        reset)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        search)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--regex --help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        show)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        sync)
            case "${cur}" in
                -*)
                    COMPREPLY=( $(compgen -W "--help" -- "${cur}") )
                    return 0
                    ;;
            esac
            ;;
        --*)
            COMPREPLY=( $(compgen -W "${global_opts}" -- "${cur}") )
            ;;
    esac
    return 0
}
complete -F _tl tl
