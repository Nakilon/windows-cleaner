module WindowsCleaner
  class SSH

    def initialize ssh_arg
      @ssh_arg = ssh_arg
      unless "C:\\WINDOWS\\system32\\cmd.exe\r\n" == (comspec = execute "echo %COMSPEC%")
        fail "default shell isn't CMD but #{comspec.inspect}"
      end
    end
    private def log str
    end

    require "nakicommon/rake"
    include ::Nakicommon::Rake
    private def execute cmd
      cmd = ["ssh", *@ssh_arg.split, cmd]
      log "[SSH] #{cmd}\n"
      self.sh_output(*cmd)
    end
    require "base64"
    def execute_powershell cmd
      time = ::Time.now
      execute("powershell -NoProfile -EncodedCommand \"#{
        (
        ::Base64.strict_encode64 "$ProgressPreference = 'SilentlyContinue'\n#{cmd}".encode ::Encoding::UTF_16LE
        ).tap do |base_cmd|
          ::File.open("ps.log.txt", "a") do |file|
            file.puts base_cmd
          end
        end
      }\"").strip.tap do
        log "[PS] took #{::Time.now - time}sec"
      end
    end

    require_relative "services"
    def services_state
      Services.new self
    end

  end
end
