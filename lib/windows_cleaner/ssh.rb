module WindowsCleaner
  class SSH

    def initialize ssh_arg
      @ssh_arg = ssh_arg
      fail unless "C:\\WINDOWS\\system32\\cmd.exe\r\n" == execute("echo %COMSPEC%")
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
        ::Base64.strict_encode64 "$ProgressPreference = 'SilentlyContinue'\n#{cmd}".encode ::Encoding::UTF_16LE
      }\"").strip.tap do
        log "[PS] took #{::Time.now - time}sec"
      end
    end

    require_relative "services"
    include Services

  end
end
