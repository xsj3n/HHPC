module HHPC.Error.GeneralError where
import Control.Exception.Base

impossibleError :: IOException
impossibleError = userError "This error should be impossible to encounter."

printResolutionError :: (Exception e) => e -> IO ()
printResolutionError err = print $ "[!] Unable to resolve STUN server name: " ++ show err

parsingErrorString :: String -> String
parsingErrorString location = "Error parsing STUN message in parser " ++ location 

