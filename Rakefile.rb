abort "prepend 'bundle exec'" unless ENV.include? "BUNDLE_GEMFILE"
task(:default){ sh "rake -T" }

require "nakicommon/refinements"
using Nakicommon::RefinementArray

desc "example: rake services_report_short'[vasya@192.168.1.111 -i my-mac-to-windows-key]'"
task :services_report_short do |_, args|
  require_relative "lib/windows_cleaner/ssh"
  puts WindowsCleaner::SSH.new(args.extras.assert_one).services_state.report_short
end

desc "example: rake services_report_long'[vasya@192.168.1.111 -i my-mac-to-windows-key]'"
task :services_report_long do |_, args|
  require_relative "lib/windows_cleaner/ssh"
  puts WindowsCleaner::SSH.new(args.extras.assert_one).services_state.report_long
end

desc "example: rake services_cleanup'[vasya@192.168.1.111 -i my-mac-to-windows-key]'"
task :services_cleanup do |_, args|
  require_relative "lib/windows_cleaner/ssh"
  ssh = WindowsCleaner::SSH.new args.extras.assert_one
  ssh.services_state.tap do |state|
    puts state.report_short
    state.cleanup
  end
  ssh.services_state.tap do |state|
    puts state.report_short
  end
end
