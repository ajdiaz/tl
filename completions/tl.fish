# fish completion for tl
complete -c tl -f
complete -c tl -n '__fish_use_subcommand' -s h -l help -d 'Print help information'
complete -c tl -n '__fish_use_subcommand' -s V -l version -d 'Print version information'
complete -c tl -n '__fish_use_subcommand' -l config -r -d 'Override the configuration file path'
complete -c tl -n '__fish_use_subcommand' -l data -r -d 'Override the data root directory'
complete -c tl -n '__fish_use_subcommand' -l repo -r -d 'Repository to operate on'

complete -c tl -n '__fish_seen_subcommand_from create' -l pull-url -r -d 'URL used to pull the timeline'
complete -c tl -n '__fish_seen_subcommand_from create' -l push-url -r -d 'URL used to push the timeline'

complete -c tl -n '__fish_seen_subcommand_from follow' -l alias -r -d 'Optional local alias for the followed user'

complete -c tl -n '__fish_seen_subcommand_from post' -l attach -r -d 'File to attach to the post'

complete -c tl -n '__fish_seen_subcommand_from reply' -l attach -r -d 'File to attach to the reply'

complete -c tl -n '__fish_seen_subcommand_from list' -l limit -r -d 'Show at most N posts'
complete -c tl -n '__fish_seen_subcommand_from list' -l user-only -d 'Only show posts from your own timeline'
complete -c tl -n '__fish_seen_subcommand_from list' -l reverse -d 'Print oldest posts first'
complete -c tl -n '__fish_seen_subcommand_from list' -l date-format -r -d 'strftime-style format for post dates'
complete -c tl -n '__fish_seen_subcommand_from list' -l show-orphans -d 'Keep replies whose original message is missing'
complete -c tl -n '__fish_seen_subcommand_from list' -l format -r -a 'table json' -d 'Output format'
complete -c tl -n '__fish_seen_subcommand_from list' -l fields -r -d 'Comma-separated columns for the table'
complete -c tl -n '__fish_seen_subcommand_from list' -l kind-post-char -r -d 'Character used to render posts in the table'
complete -c tl -n '__fish_seen_subcommand_from list' -l kind-follow-char -r -d 'Character used to render follows in the table'
complete -c tl -n '__fish_seen_subcommand_from list' -l kind-reply-char -r -d 'Character used to render replies in the table'